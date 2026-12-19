#!/usr/bin/env perl
# SafeSSL#38 (SAFESSL-ADL-18): Live Localhost TCP Perl TAP Suite Qualifying
# Upstream OpenSSL test/recipes/70-test_sslrecords.t (Tests 1..17) Against
# `safessl s_client` and `safessl s_server`.
#
# - Tests 1..7 and 17 exercise TLS 1.1 / TLS 1.2 / DTLS 1.x and are explicitly
#   SKIPped under SAFESSL-ADL-04 (Tier Red legacy protocols permanently excluded).
# - Tests 8..16 execute live over localhost TCP against SafeSSL.Cli using real
#   PQ groups (X25519MLKEM768 and HRR MLKEM768) and real TLS_AES_256_GCM_SHA384
#   AEAD via OpenSSL 4.1.1 libcrypto (`tests/tlsproxy_aead_mitm.c`, zero null
#   cipher downgrade).

use strict;
use warnings;
use Test::More tests => 37;
use File::Temp qw(tempdir);
use POSIX qw(:sys_wait_h);
use Time::HiRes qw(usleep);

my $safessl_bin = $ENV{SAFESSL_BIN} or die "SAFESSL_BIN env var is required\n";
my $proxy_bin   = $ENV{TLSPROXY_BIN} or die "TLSPROXY_BIN env var is required\n";
my $ca_pem      = $ENV{SAFESSL_CA_PEM} or die "SAFESSL_CA_PEM env var is required\n";
my $cert_pem    = $ENV{SAFESSL_CERT_PEM} or die "SAFESSL_CERT_PEM env var is required\n";
my $key_pem     = $ENV{SAFESSL_KEY_PEM} or die "SAFESSL_KEY_PEM env var is required\n";

my $tmpdir = tempdir("safessl-70-sslrecords-XXXXXX", TMPDIR => 1, CLEANUP => 1);
my @live_pids;
my @locked_dirs;

END {
    local $?;
    for my $d (@locked_dirs) {
        chmod(0700, $d) if -d $d;
    }
    for my $pid (@live_pids) {
        if ($pid && kill(0, $pid)) {
            kill('TERM', $pid);
            for (1..20) {
                last if waitpid($pid, WNOHANG) > 0;
                usleep(25_000);
            }
            if (kill(0, $pid)) {
                kill('KILL', $pid);
                waitpid($pid, 0);
            }
        }
    }
}

sub slurp_file {
    my ($path) = @_;
    open(my $fh, '<', $path) or return "";
    local $/;
    my $txt = <$fh>;
    close($fh);
    return defined($txt) ? $txt : "";
}

sub wait_for_regex_in_file {
    my ($path, $re, $timeout_ms) = @_;
    my $elapsed = 0;
    while ($elapsed <= $timeout_ms) {
        my $txt = slurp_file($path);
        if ($txt =~ $re) {
            return $1;
        }
        usleep(10_000);
        $elapsed += 10;
    }
    return undef;
}

# Signal-aware process exit decoding:
#   - Normal exit: returns 0..255 ($status >> 8)
#   - Signal termination (e.g., SIGSEGV/SIGABRT/SIGFPE): returns -(128 + sig) < 0
#   - Timeout kill: returns -255
sub decode_wait_status {
    my ($status) = @_;
    my $sig = $status & 127;
    if ($sig != 0) {
        return -(128 + $sig);
    }
    return ($status >> 8);
}

sub reap_pid {
    my ($pid, $timeout_ms) = @_;
    my $elapsed = 0;
    while ($elapsed <= $timeout_ms) {
        my $r = waitpid($pid, WNOHANG);
        if ($r == $pid) {
            return decode_wait_status($?);
        }
        usleep(10_000);
        $elapsed += 10;
    }
    kill('TERM', $pid);
    for (1..20) {
        my $r = waitpid($pid, WNOHANG);
        return decode_wait_status($?) if $r == $pid;
        usleep(25_000);
    }
    kill('KILL', $pid);
    waitpid($pid, 0);
    return -255;
}

sub spawn_to_files {
    my ($out_path, $err_path, @cmd) = @_;
    my $pid = fork();
    die "fork failed: $!" unless defined $pid;
    if ($pid == 0) {
        open(STDOUT, '>', $out_path) or POSIX::_exit(126);
        open(STDERR, '>', $err_path) or POSIX::_exit(126);
        exec(@cmd) or POSIX::_exit(127);
    }
    push @live_pids, $pid;
    return $pid;
}

sub run_proxy_case {
    my (%args) = @_;
    my $tag         = $args{tag};
    my $mode        = $args{mode};
    my $srv_groups  = $args{server_groups};
    my $cli_keylog  = $args{client_keylog};
    my $srv_keylog  = $args{server_keylog};
    my $srv_naccept = defined($args{server_naccept}) ? $args{server_naccept} : 1;
    my $lock_kl     = $args{lock_keylog};
    my $lock_dir    = $args{lock_dir};

    my $srv_out = "$tmpdir/${tag}_srv.out";
    my $srv_err = "$tmpdir/${tag}_srv.err";
    my $prx_out = "$tmpdir/${tag}_prx.out";
    my $prx_err = "$tmpdir/${tag}_prx.err";
    my $cli_out = "$tmpdir/${tag}_cli.out";
    my $cli_err = "$tmpdir/${tag}_cli.err";
    my $keylog  = defined($srv_keylog) ? $srv_keylog : "$tmpdir/${tag}_srv.keylog";
    unlink($keylog) if !defined($srv_keylog);

    my @srv_cmd = (
        $safessl_bin, 's_server',
        '-accept', '127.0.0.1:0',
        '-cert', $cert_pem,
        '-key', $key_pem,
        '-keylogfile', $keylog,
        '-reply', "SAFESSL_TLSPROXY_OK\n",
        '-naccept', "$srv_naccept",
        '-timeout', '8000',
    );
    push @srv_cmd, ('-groups', $srv_groups) if defined $srv_groups;

    my $srv_pid = spawn_to_files($srv_out, $srv_err, @srv_cmd);
    my $srv_port = wait_for_regex_in_file($srv_out, qr/ACCEPT 127\.0\.0\.1:(\d+)/, 5000);
    die "[$tag] s_server did not emit ACCEPT port; err=" . slurp_file($srv_err)
        unless defined $srv_port;

    my @prx_cmd = ($proxy_bin, $srv_port, $keylog, $mode);
    push @prx_cmd, ($lock_kl, $lock_dir) if defined($lock_kl) && defined($lock_dir);
    my $prx_pid = spawn_to_files($prx_out, $prx_err, @prx_cmd);
    my $prx_port = wait_for_regex_in_file($prx_out, qr/LISTEN_PORT=(\d+)/, 5000);
    die "[$tag] proxy did not emit LISTEN_PORT; err=" . slurp_file($prx_err)
        unless defined $prx_port;

    my @cli_cmd = (
        $safessl_bin, 's_client',
        '-connect', "127.0.0.1:$prx_port",
        '-servername', 'safessl.local',
        '-CAfile', $ca_pem,
        '-send', "PING\n",
        '-timeout', '5000',
    );
    push @cli_cmd, ('-keylogfile', $cli_keylog) if defined $cli_keylog;

    my $cli_pid = spawn_to_files($cli_out, $cli_err, @cli_cmd);
    my $cli_rc  = reap_pid($cli_pid, 10000);
    my $prx_rc  = reap_pid($prx_pid, 6000);
    my $srv_rc  = reap_pid($srv_pid, 6000);

    return {
        cli_rc  => $cli_rc,
        prx_rc  => $prx_rc,
        srv_rc  => $srv_rc,
        cli_out => slurp_file($cli_out),
        cli_err => slurp_file($cli_err),
        prx_out => slurp_file($prx_out),
        prx_err => slurp_file($prx_err),
        srv_out => slurp_file($srv_out),
        srv_err => slurp_file($srv_err),
        keylog  => $keylog,
    };
}

# Upstream 70-test_sslrecords.t Tests 1..7 (TLS 1.1 / TLS 1.2 / DTLS 1.x)
SKIP: {
    skip "SAFESSL-ADL-04 permanently excludes SSLv3/TLS 1.1/TLS 1.2/DTLS 1.x (Tier Red)", 7;
    ok(1, "Test 1: Empty records in TLSv1.2");
    ok(1, "Test 2: Empty records in TLSv1.1");
    ok(1, "Test 3: Fragmented alerts in TLSv1.2");
    ok(1, "Test 4: Changed record version in TLSv1.1");
    ok(1, "Test 5: Unrecognised record type in TLSv1.2");
    ok(1, "Test 6: Unrecognised record type in TLSv1.1");
    ok(1, "Test 7: Changed record version in TLSv1.2");
}

# Positive Control: Healthy PQ TLS 1.3 through live AEAD proxy + -keylogfile 0600 verification
{
    my $cli_kl = "$tmpdir/healthy_cli.keylog";
    my $r = run_proxy_case(tag => 'healthy', mode => 'healthy', client_keylog => $cli_kl);
    my $srv_kl_txt = slurp_file($r->{keylog});
    my $cli_kl_txt = slurp_file($cli_kl);
    my @st_srv = stat($r->{keylog});
    my @st_cli = stat($cli_kl);
    my $srv_mode = @st_srv ? ($st_srv[2] & 07777) : -1;
    my $cli_mode = @st_cli ? ($st_cli[2] & 07777) : -1;

    my $ok_healthy = (
        $r->{cli_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /LIBCRYPTO_VERSION=OpenSSL 4\./ &&
        $r->{cli_out} =~ /CONNECTION ESTABLISHED/ &&
        $r->{cli_out} =~ /Ciphersuite: TLS_AES_256_GCM_SHA384/ &&
        $r->{cli_out} =~ /Peer key exchange group: X25519MLKEM768/ &&
        $r->{cli_out} =~ /^SAFESSL_TLSPROXY_OK$/m
    );
    ok($ok_healthy, "Control: Healthy live TCP PQ TLS 1.3 (X25519MLKEM768 + TLS_AES_256_GCM_SHA384)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_out=$r->{cli_out}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");

    my $srv_lines = () = ($srv_kl_txt =~ /\n/g);
    my $cli_lines = () = ($cli_kl_txt =~ /\n/g);
    my $ok_kl = (
        $srv_mode == 0600 &&
        $cli_mode == 0600 &&
        $srv_lines == 4 &&
        $cli_lines == 4 &&
        $srv_kl_txt eq $cli_kl_txt &&
        $srv_kl_txt =~ /^CLIENT_HANDSHAKE_TRAFFIC_SECRET [0-9a-f]{64} [0-9a-f]{96}$/m &&
        $srv_kl_txt =~ /^SERVER_HANDSHAKE_TRAFFIC_SECRET [0-9a-f]{64} [0-9a-f]{96}$/m &&
        $srv_kl_txt =~ /^CLIENT_TRAFFIC_SECRET_0 [0-9a-f]{64} [0-9a-f]{96}$/m &&
        $srv_kl_txt =~ /^SERVER_TRAFFIC_SECRET_0 [0-9a-f]{64} [0-9a-f]{96}$/m
    );
    ok($ok_kl, "Control: s_client & s_server -keylogfile 0600 permissions and identical 4-epoch NSS secrets")
        or diag(sprintf("srv_mode=%o cli_mode=%o srv_lines=%d cli_lines=%d srv_len=%d cli_len=%d (raw secrets redacted)",
                        $srv_mode, $cli_mode, $srv_lines, $cli_lines, length($srv_kl_txt), length($cli_kl_txt)));
}

# Test 8: Sending a different record version (0x0302) in TLS 1.3 should fail (REC_INVALID_VERSION, alert 70)
{
    my $r = run_proxy_case(tag => 'test8', mode => 'test8');
    my $ok8 = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /CLIENT_ALERT level=2 desc=70 encrypted=1/ &&
        $r->{cli_err} =~ /handshake failed \(REC_INVALID_VERSION, alert=70\)/
    );
    ok($ok8, "Test 8: Changed record version in TLS 1.3 (0x0302 -> REC_INVALID_VERSION, alert 70)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Test 9: Sending an unrecognised record type (0x99) in TLS 1.3 should fail (REC_UNEXPECTED_MESSAGE, alert 10)
{
    my $r = run_proxy_case(tag => 'test9', mode => 'test9');
    my $ok9 = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /CLIENT_ALERT level=2 desc=10 encrypted=1/ &&
        $r->{cli_err} =~ /handshake failed \(REC_UNEXPECTED_MESSAGE, alert=10\)/
    );
    ok($ok9, "Test 9: Unrecognised record type 0x99 in TLS 1.3 (-> REC_UNEXPECTED_MESSAGE, alert 10)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Test 10: Sending an outer record type other than app data (0x16) once encrypted should fail (REC_UNEXPECTED_MESSAGE, alert 10)
{
    my $r = run_proxy_case(tag => 'test10', mode => 'test10');
    my $ok10 = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /CLIENT_ALERT level=2 desc=10 encrypted=1/ &&
        $r->{cli_err} =~ /handshake failed \(REC_UNEXPECTED_MESSAGE, alert=10\)/
    );
    ok($ok10, "Test 10: Wrong outer record type 0x16 once encrypted in TLS 1.3 (-> REC_UNEXPECTED_MESSAGE, alert 10)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Test 11: DATA_AFTER_SERVER_HELLO — ServerHello not ending on a record boundary (HS_RECORD_BOUNDARY_VIOLATION, alert 10)
{
    my $r = run_proxy_case(tag => 'test11', mode => 'test11');
    my $ok11 = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /CLIENT_ALERT level=2 desc=10 encrypted=0/ &&
        $r->{cli_err} =~ /handshake failed \(HS_RECORD_BOUNDARY_VIOLATION, alert=10\)/
    );
    ok($ok11, "Test 11: Record not on boundary in TLS 1.3 (DATA_AFTER_SERVER_HELLO -> HS_RECORD_BOUNDARY_VIOLATION, alert 10)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Test 12: DATA_AFTER_FINISHED — Finished not ending on a record boundary (HS_RECORD_BOUNDARY_VIOLATION, alert 10)
{
    my $r = run_proxy_case(tag => 'test12', mode => 'test12');
    my $ok12 = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /CLIENT_ALERT level=2 desc=10 encrypted=1/ &&
        $r->{cli_err} =~ /handshake failed \(HS_RECORD_BOUNDARY_VIOLATION, alert=10\)/
    );
    ok($ok12, "Test 12: Record not on boundary in TLS 1.3 (DATA_AFTER_FINISHED -> HS_RECORD_BOUNDARY_VIOLATION, alert 10)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Test 13: DATA_AFTER_KEY_UPDATE — KeyUpdate not ending on a record boundary (HS_RECORD_BOUNDARY_VIOLATION, alert 10)
{
    my $r = run_proxy_case(tag => 'test13', mode => 'test13');
    my $ok13 = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{srv_err} =~ /unexpected unauthenticated TCP EOF before close_notify/ &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /CLIENT_ALERT level=2 desc=10 encrypted=1/ &&
        $r->{cli_out} =~ /Peer key exchange group: X25519MLKEM768/ &&
        $r->{cli_err} =~ /post-handshake error \(HS_RECORD_BOUNDARY_VIOLATION, alert=10\)/
    );
    ok($ok13, "Test 13: Record not on boundary in TLS 1.3 (DATA_AFTER_KEY_UPDATE -> HS_RECORD_BOUNDARY_VIOLATION, alert 10)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Test 14: DATA_BETWEEN_KEY_UPDATE — App data interleaved inside fragmented KeyUpdate (HS_INTERLEAVED_APP_DATA, alert 10)
{
    my $r = run_proxy_case(tag => 'test14', mode => 'test14');
    my $ok14 = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{srv_err} =~ /unexpected unauthenticated TCP EOF before close_notify/ &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /CLIENT_ALERT level=2 desc=10 encrypted=1/ &&
        $r->{cli_out} =~ /Peer key exchange group: X25519MLKEM768/ &&
        $r->{cli_err} =~ /post-handshake error \(HS_INTERLEAVED_APP_DATA, alert=10\)/
    );
    ok($ok14, "Test 14: Data between KeyUpdate in TLS 1.3 (-> HS_INTERLEAVED_APP_DATA, alert 10)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Test 15: NO_DATA_BETWEEN_KEY_UPDATE — Fragmented KeyUpdate with no interleaved data succeeds + rekeys
{
    my $r = run_proxy_case(tag => 'test15', mode => 'test15');
    my $ok15 = (
        $r->{cli_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /SERVER_APP_REKEYED=1/ &&
        $r->{cli_out} =~ /Peer key exchange group: X25519MLKEM768/ &&
        $r->{cli_out} =~ /^SAFESSL_TLSPROXY_OK$/m
    );
    ok($ok15, "Test 15: No data between fragmented KeyUpdate in TLS 1.3 (rekey + gen-1 app data OK)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_out=$r->{cli_out}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Test 16: change_server_hello_version — Force PQ HRR (-groups MLKEM768) and rewrite post-HRR ServerHello version to 0x0301
{
    my $cli_kl16 = "$tmpdir/test16_cli.keylog";
    my $r = run_proxy_case(tag => 'test16', mode => 'test16', server_groups => 'MLKEM768', client_keylog => $cli_kl16);
    my $srv_kl16_txt = slurp_file($r->{keylog});
    my $cli_kl16_txt = slurp_file($cli_kl16);
    my $ok16 = (
        $r->{cli_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /HRR_OBSERVED=1/ &&
        $r->{prx_out} =~ /SH_AFTER_HRR_REWRITTEN=0x0301/ &&
        $r->{cli_out} =~ /Peer key exchange group: MLKEM768/ &&
        $r->{cli_out} =~ /^SAFESSL_TLSPROXY_OK$/m &&
        $srv_kl16_txt eq $cli_kl16_txt &&
        $srv_kl16_txt =~ /^SERVER_TRAFFIC_SECRET_0 [0-9a-f]{64} [0-9a-f]{96}$/m
    );
    ok($ok16, "Test 16: Bad ServerHello record version 0x0301 after PQ MLKEM768 HRR tolerated (+ HRR keylog match)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_out=$r->{cli_out}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# Upstream 70-test_sslrecords.t Test 17 (DTLS 1.2)
SKIP: {
    skip "SAFESSL-ADL-04 permanently excludes DTLS 1.2 (Tier Red)", 1;
    ok(1, "Test 17: Empty app data in DTLS");
}

# Negative CLI Controls: -keylogfile rejects '-', '', missing arg, and unwritable paths on both s_client and s_server
sub run_cli_expect_fail {
    my ($tag, $expected_re, @cmd) = @_;
    my $out = "$tmpdir/neg_${tag}.out";
    my $err = "$tmpdir/neg_${tag}.err";
    my $pid = spawn_to_files($out, $err, @cmd);
    my $rc  = reap_pid($pid, 5000);
    my $etxt = slurp_file($err);
    my $matched = ($rc == 1 && ($etxt =~ $expected_re)) ? 1 : 0;
    return ($matched, "rc=$rc err=$etxt");
}

{
    my ($ok, $d) = run_cli_expect_fail('cli_dash', qr/s_client: -keylogfile requires a non-empty file path/,
        $safessl_bin, 's_client', '-connect', '127.0.0.1:4433', '-keylogfile', '-');
    ok($ok, "Negative CLI: s_client rejects -keylogfile -") or diag($d);
}
{
    my ($ok, $d) = run_cli_expect_fail('cli_empty', qr/s_client: -keylogfile requires a non-empty file path/,
        $safessl_bin, 's_client', '-connect', '127.0.0.1:4433', '-keylogfile', '');
    ok($ok, "Negative CLI: s_client rejects -keylogfile ''") or diag($d);
}
{
    my ($ok, $d) = run_cli_expect_fail('cli_missing', qr/s_client: -keylogfile requires a file path/,
        $safessl_bin, 's_client', '-connect', '127.0.0.1:4433', '-keylogfile');
    ok($ok, "Negative CLI: s_client rejects missing -keylogfile arg") or diag($d);
}
{
    my ($ok, $d) = run_cli_expect_fail('srv_dash', qr/s_server: -keylogfile requires a non-empty file path/,
        $safessl_bin, 's_server', '-accept', '127.0.0.1:0', '-timeout', '200', '-cert', $cert_pem, '-key', $key_pem, '-keylogfile', '-');
    ok($ok, "Negative CLI: s_server rejects -keylogfile -") or diag($d);
}
{
    my ($ok, $d) = run_cli_expect_fail('srv_empty', qr/s_server: -keylogfile requires a non-empty file path/,
        $safessl_bin, 's_server', '-accept', '127.0.0.1:0', '-timeout', '200', '-cert', $cert_pem, '-key', $key_pem, '-keylogfile', '');
    ok($ok, "Negative CLI: s_server rejects -keylogfile ''") or diag($d);
}
{
    my ($ok, $d) = run_cli_expect_fail('srv_missing', qr/s_server: -keylogfile requires a file path/,
        $safessl_bin, 's_server', '-accept', '127.0.0.1:0', '-timeout', '200', '-cert', $cert_pem, '-key', $key_pem, '-keylogfile');
    ok($ok, "Negative CLI: s_server rejects missing -keylogfile arg") or diag($d);
}
{
    my $bad_cli_kl = "$tmpdir/no_such_dir_cli/client.keylog";
    my $r = run_proxy_case(tag => 'neg_cli_write', mode => 'healthy', client_keylog => $bad_cli_kl);
    my $err_cnt = () = ($r->{cli_err} =~ /s_client: Cannot create output file/g);
    my $ok_w = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $err_cnt == 1 &&
        $r->{cli_out} !~ /CONNECTION ESTABLISHED/
    );
    ok($ok_w, "Negative CLI: s_client fails closed at hs epoch (exit 1) when -keylogfile path is unwritable")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc} err_cnt=$err_cnt\ncli_out=$r->{cli_out}\ncli_err=$r->{cli_err}\nsrv_err=$r->{srv_err}");
}
{
    my $bad_srv_kl = "$tmpdir/no_such_dir_srv/server.keylog";
    my $r = run_proxy_case(tag => 'neg_srv_write', mode => 'healthy', server_keylog => $bad_srv_kl);
    my $ok_w = (
        $r->{srv_rc} == 1 &&
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 1 &&
        $r->{srv_err} =~ /s_server: Cannot create output file/
    );
    ok($ok_w, "Negative CLI: s_server (-naccept 1) fails closed (exit 1) when -keylogfile path is unwritable")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nsrv_err=$r->{srv_err}");
}
{
    # Multi-accept (-naccept 2) server keylog write failure control:
    # Unmutated s_server sets finalRc=1 on connection #1 and exits immediately with rc=1.
    # If finalRc propagation were masked (e.g. M12b), s_server stays alive for connection #2,
    # accepts the 2nd client cleanly, and exits 0 (zero timeout / zero signal crash).
    my $bad_srv_kl2 = "$tmpdir/no_such_dir_srv2/server2.keylog";
    my $srv_out = "$tmpdir/neg_srv_n2_srv.out";
    my $srv_err = "$tmpdir/neg_srv_n2_srv.err";
    my $srv_pid = spawn_to_files($srv_out, $srv_err,
        $safessl_bin, 's_server',
        '-accept', '127.0.0.1:0',
        '-cert', $cert_pem,
        '-key', $key_pem,
        '-keylogfile', $bad_srv_kl2,
        '-reply', "SAFESSL_TLSPROXY_OK\n",
        '-naccept', '2',
        '-timeout', '2000',
    );
    my $srv_port = wait_for_regex_in_file($srv_out, qr/ACCEPT 127\.0\.0\.1:(\d+)/, 5000);
    die "[neg_srv_write_n2] s_server did not emit ACCEPT port" unless defined $srv_port;

    my $c1_pid = spawn_to_files("$tmpdir/neg_srv_n2_c1.out", "$tmpdir/neg_srv_n2_c1.err",
        $safessl_bin, 's_client', '-connect', "127.0.0.1:$srv_port",
        '-servername', 'safessl.local', '-CAfile', $ca_pem, '-send', "PING\n", '-timeout', '2000');
    my $c1_rc = reap_pid($c1_pid, 4000);

    # Give s_server a brief moment to exit cleanly if finalRc was propagated; if still alive, send client #2
    my $srv_rc;
    for (1..20) {
        my $r = waitpid($srv_pid, WNOHANG);
        if ($r == $srv_pid) {
            $srv_rc = decode_wait_status($?);
            last;
        }
        usleep(10_000);
    }
    my $c2_rc = -1;
    if (!defined $srv_rc) {
        my $c2_pid = spawn_to_files("$tmpdir/neg_srv_n2_c2.out", "$tmpdir/neg_srv_n2_c2.err",
            $safessl_bin, 's_client', '-connect', "127.0.0.1:$srv_port",
            '-servername', 'safessl.local', '-CAfile', $ca_pem, '-send', "PING\n", '-timeout', '2000');
        $c2_rc = reap_pid($c2_pid, 4000);
        $srv_rc = reap_pid($srv_pid, 4000);
    }
    my $srv_etxt = slurp_file($srv_err);
    my $ok_w2 = (
        $srv_rc == 1 &&
        $c1_rc == 1 &&
        $c2_rc == -1 &&
        $srv_etxt =~ /s_server: Cannot create output file/
    );
    ok($ok_w2, "Negative CLI: s_server (-naccept 2) propagates -keylogfile write failure to exit 1")
        or diag("srv_rc=$srv_rc c1_rc=$c1_rc c2_rc=$c2_rc\nsrv_err=$srv_etxt");
}
{
    my $cli_app_dir = "$tmpdir/cli_app_lock";
    mkdir($cli_app_dir, 0700) or die "mkdir $cli_app_dir: $!";
    push @locked_dirs, $cli_app_dir;
    my $cli_app_kl = "$cli_app_dir/client.keylog";
    my $r = run_proxy_case(
        tag => 'neg_cli_app_write',
        mode => 'app_kl_fail_cli',
        client_keylog => $cli_app_kl,
        lock_keylog => $cli_app_kl,
        lock_dir => $cli_app_dir,
    );
    chmod(0700, $cli_app_dir);
    my $ok_ca = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /CLI_HS_KEYLOG_WRITTEN=1/ &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{cli_err} =~ /s_client: Cannot create output file/ &&
        $r->{cli_out} !~ /CONNECTION ESTABLISHED/
    );
    ok($ok_ca, "Negative CLI: s_client fails closed at app epoch (exit 1) when second -keylogfile flush fails")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_out=$r->{cli_out}\ncli_err=$r->{cli_err}\nsrv_err=$r->{srv_err}");
}
{
    # Application-epoch multi-accept (-naccept 2) server keylog write failure control:
    # Connection #1 writes hs-epoch keylog cleanly, proxy locks dir 0500 before ClientFinished,
    # app-epoch keylog write fails -> unmutated s_server sets finalRc=1 and exits 1 immediately.
    # If app-epoch finalRc propagation is masked (M12d), s_server stays alive for connection #2,
    # accepts the 2nd client cleanly, and exits 0 (zero timeout / zero signal crash).
    my $srv_app_dir = "$tmpdir/srv_app_lock";
    mkdir($srv_app_dir, 0700) or die "mkdir $srv_app_dir: $!";
    push @locked_dirs, $srv_app_dir;
    my $srv_app_kl = "$srv_app_dir/server.keylog";
    my $srv_out = "$tmpdir/neg_srv_app_srv.out";
    my $srv_err = "$tmpdir/neg_srv_app_srv.err";
    my $prx_out = "$tmpdir/neg_srv_app_prx.out";
    my $prx_err = "$tmpdir/neg_srv_app_prx.err";
    my $c1_out  = "$tmpdir/neg_srv_app_c1.out";
    my $c1_err  = "$tmpdir/neg_srv_app_c1.err";

    my $srv_pid = spawn_to_files($srv_out, $srv_err,
        $safessl_bin, 's_server',
        '-accept', '127.0.0.1:0',
        '-cert', $cert_pem,
        '-key', $key_pem,
        '-keylogfile', $srv_app_kl,
        '-reply', "SAFESSL_TLSPROXY_OK\n",
        '-naccept', '2',
        '-timeout', '2000',
    );
    my $srv_port = wait_for_regex_in_file($srv_out, qr/ACCEPT 127\.0\.0\.1:(\d+)/, 5000);
    die "[neg_srv_app_write] s_server did not emit ACCEPT port" unless defined $srv_port;

    my $prx_pid = spawn_to_files($prx_out, $prx_err,
        $proxy_bin, $srv_port, $srv_app_kl, 'app_kl_fail_srv', $srv_app_kl, $srv_app_dir);
    my $prx_port = wait_for_regex_in_file($prx_out, qr/LISTEN_PORT=(\d+)/, 5000);
    die "[neg_srv_app_write] proxy did not emit LISTEN_PORT" unless defined $prx_port;

    my $c1_pid = spawn_to_files($c1_out, $c1_err,
        $safessl_bin, 's_client', '-connect', "127.0.0.1:$prx_port",
        '-servername', 'safessl.local', '-CAfile', $ca_pem, '-send', "PING\n", '-timeout', '3000');
    my $c1_rc  = reap_pid($c1_pid, 6000);
    my $prx_rc = reap_pid($prx_pid, 5000);

    my $srv_rc;
    for (1..20) {
        my $r = waitpid($srv_pid, WNOHANG);
        if ($r == $srv_pid) {
            $srv_rc = decode_wait_status($?);
            last;
        }
        usleep(10_000);
    }
    my $c2_rc = -1;
    if (!defined $srv_rc) {
        chmod(0700, $srv_app_dir);
        my $c2_pid = spawn_to_files("$tmpdir/neg_srv_app_c2.out", "$tmpdir/neg_srv_app_c2.err",
            $safessl_bin, 's_client', '-connect', "127.0.0.1:$srv_port",
            '-servername', 'safessl.local', '-CAfile', $ca_pem, '-send', "PING\n", '-timeout', '2000');
        $c2_rc = reap_pid($c2_pid, 4000);
        $srv_rc = reap_pid($srv_pid, 4000);
    }
    chmod(0700, $srv_app_dir);
    my $prx_txt = slurp_file($prx_out);
    my $srv_etxt = slurp_file($srv_err);
    my $c1_txt = slurp_file($c1_out);
    my $c1_etxt = slurp_file($c1_err);
    my $ok_sa = (
        $srv_rc == 1 &&
        $prx_rc == 0 &&
        $c1_rc == 1 &&
        $c2_rc == -1 &&
        $prx_txt =~ /SRV_HS_KEYLOG_WRITTEN=1/ &&
        $prx_txt =~ /PROXY_OK=1/ &&
        $srv_etxt =~ /s_server: Cannot create output file/ &&
        $c1_etxt =~ /unexpected unauthenticated TCP EOF before close_notify/ &&
        $c1_txt !~ /^SAFESSL_TLSPROXY_OK$/m
    );
    ok($ok_sa, "Negative CLI: s_server (-naccept 2) fails closed at app epoch (exit 1) when second -keylogfile flush fails")
        or diag("srv_rc=$srv_rc prx_rc=$prx_rc c1_rc=$c1_rc c2_rc=$c2_rc\nprx_out=$prx_txt\nsrv_err=$srv_etxt");
}
{
    # Control: s_client post-handshake OutFlightLength transmission via KeyUpdate(update_requested=1)
    my $r = run_proxy_case(tag => 'test15_req', mode => 'test15_req');
    my $ok_req = (
        $r->{cli_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /SERVER_APP_REKEYED=1/ &&
        $r->{prx_out} =~ /CLIENT_KEYUPDATE_REPLY=1/ &&
        $r->{prx_out} =~ /CLIENT_GEN1_CLOSE_NOTIFY=1/ &&
        $r->{cli_out} =~ /Peer key exchange group: X25519MLKEM768/ &&
        $r->{cli_out} =~ /^SAFESSL_TLSPROXY_OK$/m
    );
    ok($ok_req, "Control: s_client post-handshake KeyUpdate(update_requested=1) transmits gen-0 reply and gen-1 close_notify")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_out=$r->{cli_out}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    # Control (ADL-18 §3): s_server (-naccept 2) maintains zero cross-connection secret accumulation
    my $srv_n2_kl = "$tmpdir/n2_iso_srv.keylog";
    my $c1_n2_kl  = "$tmpdir/n2_iso_c1.keylog";
    my $c2_n2_kl  = "$tmpdir/n2_iso_c2.keylog";
    my $srv_out   = "$tmpdir/n2_iso_srv.out";
    my $srv_err   = "$tmpdir/n2_iso_srv.err";

    my $srv_pid = spawn_to_files($srv_out, $srv_err,
        $safessl_bin, 's_server',
        '-accept', '127.0.0.1:0',
        '-cert', $cert_pem,
        '-key', $key_pem,
        '-keylogfile', $srv_n2_kl,
        '-reply', "SAFESSL_TLSPROXY_OK\n",
        '-naccept', '2',
        '-timeout', '5000',
    );
    my $srv_port = wait_for_regex_in_file($srv_out, qr/ACCEPT 127\.0\.0\.1:(\d+)/, 5000);
    die "[n2_iso] s_server did not emit ACCEPT port" unless defined $srv_port;

    my $c1_pid = spawn_to_files("$tmpdir/n2_iso_c1.out", "$tmpdir/n2_iso_c1.err",
        $safessl_bin, 's_client', '-connect', "127.0.0.1:$srv_port",
        '-servername', 'safessl.local', '-CAfile', $ca_pem,
        '-keylogfile', $c1_n2_kl, '-send', "PING1\n", '-timeout', '4000');
    my $c1_rc = reap_pid($c1_pid, 6000);

    my $c2_pid = spawn_to_files("$tmpdir/n2_iso_c2.out", "$tmpdir/n2_iso_c2.err",
        $safessl_bin, 's_client', '-connect', "127.0.0.1:$srv_port",
        '-servername', 'safessl.local', '-CAfile', $ca_pem,
        '-keylogfile', $c2_n2_kl, '-send', "PING2\n", '-timeout', '4000');
    my $c2_rc  = reap_pid($c2_pid, 6000);
    my $srv_rc = reap_pid($srv_pid, 6000);

    my $srv_txt = slurp_file($srv_n2_kl);
    my $c1_txt  = slurp_file($c1_n2_kl);
    my $c2_txt  = slurp_file($c2_n2_kl);
    my @st_s = stat($srv_n2_kl);
    my $s_mode = @st_s ? ($st_s[2] & 07777) : -1;
    my $s_lines = () = ($srv_txt =~ /\n/g);
    my $c1_lines = () = ($c1_txt =~ /\n/g);
    my $c2_lines = () = ($c2_txt =~ /\n/g);
    my $ok_iso = (
        $srv_rc == 0 &&
        $c1_rc == 0 &&
        $c2_rc == 0 &&
        $s_mode == 0600 &&
        $s_lines == 4 &&
        $c1_lines == 4 &&
        $c2_lines == 4 &&
        $srv_txt eq $c2_txt &&
        $srv_txt ne $c1_txt &&
        $c1_txt ne $c2_txt
    );
    ok($ok_iso, "Control: s_server (-naccept 2) isolates -keylogfile per connection (0600, 4 lines, zero conn-1 accumulation)")
        or diag(sprintf("srv_rc=%d c1_rc=%d c2_rc=%d mode=%o s_lines=%d c1_lines=%d c2_lines=%d eq_c2=%d ne_c1=%d (raw secrets redacted)",
                        $srv_rc, $c1_rc, $c2_rc, $s_mode, $s_lines, $c1_lines, $c2_lines,
                        ($srv_txt eq $c2_txt ? 1 : 0), ($srv_txt ne $c1_txt ? 1 : 0)));
}
{
    my $sigsegv_rc = decode_wait_status(11);
    my $ok_exit0   = decode_wait_status(0);
    my $ok_exit1   = decode_wait_status(1 << 8);
    my $ok_dec = ($sigsegv_rc == -139 && $ok_exit0 == 0 && $ok_exit1 == 1);
    ok($ok_dec, "Harness control: decode_wait_status distinguishes SIGSEGV (-139) from clean exit 0/1")
        or diag("sigsegv_rc=$sigsegv_rc ok_exit0=$ok_exit0 ok_exit1=$ok_exit1");
}
{
    # Control: pending encrypted KeyUpdate handshake fragment across a complete TLS 1.3 record stalls until idle timeout -> s_client fails closed without close_notify (SafeSSL#40)
    my $r = run_proxy_case(tag => 'test15_stall', mode => 'test15_stall');
    my $ok_stall = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /^C2S_AFTER_STALL=0$/m &&
        $r->{cli_err} =~ /post-handshake receive failed \(TCP read timed out mid-handshake-message\)/
    );
    ok($ok_stall, "Control: s_client pending handshake-fragment timeout fails closed without close_notify (exit 1)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    # Control: RFC 8446 §6.1 authenticated server reciprocal close_notify (OpenSSL 4.1.1 libcrypto AEAD decrypt proves level=1 desc=0 encrypted=1)
    my $r = run_proxy_case(tag => 'bidir_cn_srv', mode => 'bidir_cn_srv');
    my $ok_srv_cn = (
        $r->{cli_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /^SERVER_RECIPROCAL_CLOSE_NOTIFY level=1 desc=0 encrypted=1$/m
    );
    ok($ok_srv_cn, "Control: RFC 8446 §6.1 s_server emits AEAD-verified reciprocal close_notify (level=1, desc=0, encrypted=1)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    # Control: RFC 8446 §6.1 authenticated client reciprocal close_notify (OpenSSL 4.1.1 libcrypto AEAD decrypt proves level=1 desc=0 encrypted=1)
    my $r = run_proxy_case(tag => 'bidir_cn_cli', mode => 'bidir_cn_cli');
    my $ok_cli_cn = (
        $r->{cli_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /^CLIENT_RECIPROCAL_CLOSE_NOTIFY level=1 desc=0 encrypted=1$/m
    );
    ok($ok_cli_cn, "Control: RFC 8446 §6.1 s_client emits AEAD-verified reciprocal close_notify (level=1, desc=0, encrypted=1)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\ncli_err=$r->{cli_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    # Control: server-side pending encrypted KeyUpdate handshake fragment across a complete TLS 1.3 record stalls until idle timeout -> s_server fails closed without close_notify (SafeSSL#53)
    my $r = run_proxy_case(tag => 'test15_stall_srv', mode => 'test15_stall_srv');
    my $ok_stall_srv = (
        $r->{cli_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{prx_out} =~ /PROXY_OK=1/ &&
        $r->{prx_out} =~ /^S2C_AFTER_STALL=0$/m &&
        $r->{srv_err} =~ /post-handshake receive failed \(TCP read timed out mid-handshake-message\)/
    );
    ok($ok_stall_srv, "Control: s_server pending handshake-fragment timeout fails closed without close_notify (exit 1)")
        or diag("cli_rc=$r->{cli_rc} prx_rc=$r->{prx_rc} srv_rc=$r->{srv_rc}\nsrv_err=$r->{srv_err}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\ncli_err=$r->{cli_err}");
}
