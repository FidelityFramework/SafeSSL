#!/usr/bin/env perl
# SafrSSL#60: Live Localhost TCP Perl TAP Suite Qualifying Upstream OpenSSL
# TLSProxy Wire-Mutation Recipes Against Live OpenSSL 4.1.1 and `SafrSSL.Cli`:
#   - 70-test_tls13kexmodes.t (missing/empty/non-DHE/unknown psk_key_exchange_modes)
#   - 70-test_tls13psk.t (pre_shared_key ordering, binder tamper, ticket replay)
#   - 70-test_tls13alerts.t (unencrypted alerts after ServerHello)
#   - 70-test_tlspskext.t (PSK extension presence, unknown-ID fallback, unsolicited/prohibited/malformed PSK)
#   - 70-test_sslextension.t (unknown CH ext, duplicate CH/SH ext, unsolicited SH/EE ext incl. UNSOLICITED_SERVER_NAME_TLS13)
#
# Uses real PQ groups (X25519MLKEM768), ML-DSA-65 certs, and real OpenSSL 4.1.1
# libcrypto AES-256-GCM AEAD via `tests/tlsproxy_aead_mitm.c` (zero skips).

use strict;
use warnings;
use Test::More tests => 31;
use File::Temp qw(tempdir);
use POSIX qw(:sys_wait_h);
use Time::HiRes qw(usleep);

my $safrssl_bin = $ENV{SAFRSSL_BIN} or die "SAFRSSL_BIN env var is required\n";
my $openssl_bin = $ENV{OPENSSL_BIN} or die "OPENSSL_BIN env var is required\n";
my $proxy_bin   = $ENV{TLSPROXY_BIN} or die "TLSPROXY_BIN env var is required\n";
my $ca_pem      = $ENV{SAFRSSL_CA_PEM} or die "SAFRSSL_CA_PEM env var is required\n";
my $cert_pem    = $ENV{SAFRSSL_CERT_PEM} or die "SAFRSSL_CERT_PEM env var is required\n";
my $key_pem     = $ENV{SAFRSSL_KEY_PEM} or die "SAFRSSL_KEY_PEM env var is required\n";

my $tmpdir = tempdir("safrssl-60-tlsproxy-XXXXXX", TMPDIR => 1, CLEANUP => 1);
my %live_pids;

END {
    local $?;
    for my $pid (keys %live_pids) {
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
        delete $live_pids{$pid};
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
            my $rc = decode_wait_status($?);
            delete $live_pids{$pid};
            return $rc;
        }
        usleep(10_000);
        $elapsed += 10;
    }
    kill('TERM', $pid);
    for (1..20) {
        my $r = waitpid($pid, WNOHANG);
        if ($r == $pid) {
            delete $live_pids{$pid};
            return -255;
        }
        usleep(25_000);
    }
    kill('KILL', $pid);
    waitpid($pid, 0);
    delete $live_pids{$pid};
    return -255;
}

sub spawn_to_files {
    my ($out_path, $err_path, $stdin_str, @cmd) = @_;
    my $in_path;
    if (defined $stdin_str) {
        $in_path = "${out_path}.stdin";
        open(my $ifh, '>', $in_path) or die "open $in_path: $!";
        print $ifh $stdin_str;
        close($ifh);
    }
    my $pid = fork();
    die "fork failed: $!" unless defined $pid;
    if ($pid == 0) {
        if (defined $in_path) {
            open(STDIN, '<', $in_path) or POSIX::_exit(126);
        }
        open(STDOUT, '>', $out_path) or POSIX::_exit(126);
        open(STDERR, '>', $err_path) or POSIX::_exit(126);
        exec(@cmd) or POSIX::_exit(127);
    }
    $live_pids{$pid} = 1;
    return $pid;
}

sub start_safrssl_server {
    my (%args) = @_;
    my $tag         = $args{tag};
    my $naccept     = defined($args{naccept}) ? $args{naccept} : 1;
    my $num_tickets = $args{num_tickets};
    my $keylog      = "$tmpdir/${tag}_srv.keylog";
    unlink($keylog);
    my $srv_out = "$tmpdir/${tag}_srv.out";
    my $srv_err = "$tmpdir/${tag}_srv.err";

    my @srv_cmd = (
        $safrssl_bin, 's_server',
        '-accept', '127.0.0.1:0',
        '-cert', $cert_pem,
        '-key', $key_pem,
        '-keylogfile', $keylog,
        '-reply', "SAFRSSL_TLSPROXY_OK\n",
        '-naccept', "$naccept",
        '-timeout', '8000',
    );
    push @srv_cmd, ('-num_tickets', "$num_tickets") if defined $num_tickets;

    my $srv_pid = spawn_to_files($srv_out, $srv_err, undef, @srv_cmd);
    my $srv_port = wait_for_regex_in_file($srv_out, qr/ACCEPT 127\.0\.0\.1:(\d+)/, 5000);
    die "[$tag] s_server did not emit ACCEPT port; err=" . slurp_file($srv_err)
        unless defined $srv_port;

    return {
        pid     => $srv_pid,
        port    => $srv_port,
        out     => $srv_out,
        err     => $srv_err,
        keylog  => $keylog,
    };
}

sub run_proxy_safrssl_case {
    my (%args) = @_;
    my $tag         = $args{tag};
    my $mode        = $args{mode};
    my $num_tickets = $args{num_tickets};
    my $no_sni      = $args{no_servername} ? 1 : 0;
    my $verify_host = $args{verify_hostname};

    my $srv = start_safrssl_server(tag => $tag, naccept => 1, num_tickets => $num_tickets);
    my $prx_out = "$tmpdir/${tag}_prx.out";
    my $prx_err = "$tmpdir/${tag}_prx.err";
    my $cli_out = "$tmpdir/${tag}_cli.out";
    my $cli_err = "$tmpdir/${tag}_cli.err";

    my $prx_pid = spawn_to_files($prx_out, $prx_err, undef,
        $proxy_bin, $srv->{port}, $srv->{keylog}, $mode);
    my $prx_port = wait_for_regex_in_file($prx_out, qr/LISTEN_PORT=(\d+)/, 5000);
    die "[$tag] proxy did not emit LISTEN_PORT; err=" . slurp_file($prx_err)
        unless defined $prx_port;

    my @cli_cmd = (
        $safrssl_bin, 's_client',
        '-connect', "127.0.0.1:$prx_port",
        ($no_sni ? ('-noservername') : ('-servername', 'safrssl.local')),
        '-CAfile', $ca_pem,
        '-send', "PING\n",
        '-timeout', '5000',
    );
    push @cli_cmd, ('-verify_hostname', $verify_host) if defined $verify_host;
    my $cli_pid = spawn_to_files($cli_out, $cli_err, undef, @cli_cmd);
    my $cli_rc = reap_pid($cli_pid, 10000);
    my $prx_rc = reap_pid($prx_pid, 6000);
    my $srv_rc = reap_pid($srv->{pid}, 6000);

    return {
        cli_rc  => $cli_rc,
        prx_rc  => $prx_rc,
        srv_rc  => $srv_rc,
        cli_out => slurp_file($cli_out),
        cli_err => slurp_file($cli_err),
        prx_out => slurp_file($prx_out),
        prx_err => slurp_file($prx_err),
        srv_out => slurp_file($srv->{out}),
        srv_err => slurp_file($srv->{err}),
    };
}

sub run_openssl_client {
    my ($tag, $port, $extra_args_ref) = @_;
    my $out = "$tmpdir/${tag}_ossl.out";
    my $err = "$tmpdir/${tag}_ossl.err";
    my @cmd = (
        $openssl_bin, 's_client',
        '-connect', "127.0.0.1:$port",
        '-servername', 'safrssl.local',
        '-CAfile', $ca_pem,
        '-verify_return_error',
        '-groups', 'X25519MLKEM768',
        '-ciphersuites', 'TLS_AES_256_GCM_SHA384',
        '-ign_eof',
        @{$extra_args_ref},
    );
    my $pid = spawn_to_files($out, $err, "PING\n", @cmd);
    my $rc  = reap_pid($pid, 8000);
    return {
        rc  => $rc,
        out => slurp_file($out),
        err => slurp_file($err),
    };
}

# Helper: start safrssl s_server (-naccept 2 -num_tickets 1), issue a real PQ session ticket
# via live OpenSSL 4.1.1 s_client -sess_out, then run a second OpenSSL 4.1.1 s_client -sess_in
# connection through the TLSProxy in the requested mode. Returns structured result (never calls
# die on missing ticket so mutants produce clean TAP assertion failures with exact plan integrity).
sub run_psk_mutation_case {
    my ($tag, $mode) = @_;
    my $sess_file = "$tmpdir/${tag}.sess";
    unlink($sess_file);

    my $srv = start_safrssl_server(tag => $tag, naccept => 2, num_tickets => 1);
    my $c1 = run_openssl_client("${tag}_c1", $srv->{port}, [ '-sess_out', $sess_file ]);
    my $has_sess = ($c1->{rc} == 0 && -s $sess_file) ? 1 : 0;
    if (!$has_sess) {
        kill('TERM', $srv->{pid});
        my $srv_rc = reap_pid($srv->{pid}, 2000);
        return {
            c1_rc    => $c1->{rc},
            has_sess => 0,
            c2_rc    => -1,
            c2_out   => "",
            c2_err   => "initial ticket issuance failed (no session saved)",
            prx_rc   => -1,
            prx_out  => "",
            prx_err  => "",
            srv_rc   => $srv_rc,
            srv_out  => slurp_file($srv->{out}),
            srv_err  => slurp_file($srv->{err}),
        };
    }

    my $prx_out = "$tmpdir/${tag}_prx.out";
    my $prx_err = "$tmpdir/${tag}_prx.err";
    my $prx_pid = spawn_to_files($prx_out, $prx_err, undef,
        $proxy_bin, $srv->{port}, $srv->{keylog}, $mode);
    my $prx_port = wait_for_regex_in_file($prx_out, qr/LISTEN_PORT=(\d+)/, 5000);
    die "[$tag] proxy did not emit LISTEN_PORT; err=" . slurp_file($prx_err)
        unless defined $prx_port;

    my $c2 = run_openssl_client("${tag}_c2", $prx_port, [ '-sess_in', $sess_file ]);
    my $prx_rc = reap_pid($prx_pid, 6000);
    my $srv_rc = reap_pid($srv->{pid}, 6000);

    return {
        c1_rc    => $c1->{rc},
        has_sess => 1,
        c2_rc    => $c2->{rc},
        c2_out   => $c2->{out},
        c2_err   => $c2->{err},
        prx_rc   => $prx_rc,
        prx_out  => slurp_file($prx_out),
        prx_err  => slurp_file($prx_err),
        srv_rc   => $srv_rc,
        srv_out  => slurp_file($srv->{out}),
        srv_err  => slurp_file($srv->{err}),
    };
}

# =============================================================================
# 1. 70-test_tls13kexmodes.t (Tests 1..5)
# =============================================================================
{
    my $r = run_psk_mutation_case('kex_resume_ok', 'psk_inspect');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /^CH_HAS_PSK=1$/m &&
        $r->{prx_out} =~ /^CH_HAS_PSK_KEX_MODES=1$/m &&
        $r->{prx_out} =~ /^SH_HAS_PSK=1$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_out} =~ /^SERVER PSK_RESUMED=false$/m &&
        $r->{srv_out} =~ /^SERVER PSK_RESUMED=true$/m &&
        $r->{c2_out}  =~ /^SAFRSSL_TLSPROXY_OK$/m
    );
    ok($ok, "70-test_tls13kexmodes: positive PQ X25519MLKEM768 psk_dhe_ke ticket issuance and resumption")
        or diag("c1=$r->{c1_rc} has_sess=$r->{has_sess} c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nsrv_out=$r->{srv_out}\nsrv_err=$r->{srv_err}\nc2_err=$r->{c2_err}");
}
{
    my $r = run_psk_mutation_case('kex_strip_modes', 'kex_strip_modes');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=109 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_err} =~ /handshake rejected \(HS_MISSING_EXTENSION, alert=109\)/
    );
    ok($ok, "70-test_tls13kexmodes: DELETE_EXTENSION (missing psk_key_exchange_modes -> HS_MISSING_EXTENSION, alert 109)")
        or diag("c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    my $r = run_psk_mutation_case('kex_empty_modes', 'kex_empty_modes');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=50 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_err} =~ /handshake rejected \(HS_DECODE_ERROR, alert=50\)/
    );
    ok($ok, "70-test_tls13kexmodes: EMPTY_EXTENSION (empty psk_key_exchange_modes -> HS_DECODE_ERROR, alert 50)")
        or diag("c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    my $r = run_psk_mutation_case('kex_non_dhe_only', 'kex_non_dhe_only');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=47 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_err} =~ /handshake rejected \(HS_ILLEGAL_PARAMETER, alert=47\)/
    );
    ok($ok, "70-test_tls13kexmodes: NON_DHE_KEX_MODE_ONLY (psk_ke only strictly refused per SAFRSSL-ADL-04 -> alert 47)")
        or diag("c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    my $r = run_psk_mutation_case('kex_unknown_modes', 'kex_unknown_modes');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=47 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_err} =~ /handshake rejected \(HS_ILLEGAL_PARAMETER, alert=47\)/
    );
    ok($ok, "70-test_tls13kexmodes: UNKNOWN_KEX_MODES (unknown modes only -> HS_ILLEGAL_PARAMETER, alert 47)")
        or diag("c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}

# =============================================================================
# 2. 70-test_tls13psk.t (Tests 6..8)
# =============================================================================
{
    my $r = run_psk_mutation_case('psk_not_last', 'psk_not_last');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=47 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_err} =~ /handshake rejected \(HS_ILLEGAL_PARAMETER, alert=47\)/
    );
    ok($ok, "70-test_tls13psk: PSK_LAST_FIRST_CH (pre_shared_key not last -> HS_ILLEGAL_PARAMETER, alert 47)")
        or diag("c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    my $r = run_psk_mutation_case('psk_bad_binder', 'psk_bad_binder');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=51 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_err} =~ /handshake rejected \(HS_PSK_BINDER_MISMATCH, alert=51\)/
    );
    ok($ok, "70-test_tls13psk: tampered PSK binder -> HS_PSK_BINDER_MISMATCH (decrypt_error, alert 51)")
        or diag("c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nprx_err=$r->{prx_err}\nsrv_err=$r->{srv_err}");
}
{
    # Single-use ticket replay across 3 connections on one safrssl s_server (-naccept 3 -num_tickets 1)
    my $sess_file = "$tmpdir/psk_replay.sess";
    unlink($sess_file);
    my $srv = start_safrssl_server(tag => 'psk_replay', naccept => 3, num_tickets => 1);
    my $c1 = run_openssl_client('psk_replay_c1', $srv->{port}, [ '-sess_out', $sess_file ]);
    my $ok = 0;
    my ($c2_rc, $c3_rc, $prx_rc, $srv_rc) = (-1, -1, -1, -1);
    my ($prx_txt, $srv_out, $srv_err) = ("", "", "");
    if ($c1->{rc} == 0 && -s $sess_file) {
        my $c2 = run_openssl_client('psk_replay_c2', $srv->{port}, [ '-sess_in', $sess_file ]);
        $c2_rc = $c2->{rc};

        my $prx_out = "$tmpdir/psk_replay_prx.out";
        my $prx_err = "$tmpdir/psk_replay_prx.err";
        my $prx_pid = spawn_to_files($prx_out, $prx_err, undef,
            $proxy_bin, $srv->{port}, $srv->{keylog}, 'psk_inspect');
        my $prx_port = wait_for_regex_in_file($prx_out, qr/LISTEN_PORT=(\d+)/, 5000);
        die "[psk_replay] proxy did not emit LISTEN_PORT" unless defined $prx_port;

        my $c3 = run_openssl_client('psk_replay_c3', $prx_port, [ '-sess_in', $sess_file ]);
        $c3_rc  = $c3->{rc};
        $prx_rc = reap_pid($prx_pid, 6000);
        $srv_rc = reap_pid($srv->{pid}, 6000);
        $prx_txt = slurp_file($prx_out);
        $srv_out = slurp_file($srv->{out});
        $srv_err = slurp_file($srv->{err});
        $ok = (
            $c1->{rc} == 0 &&
            $c2_rc == 0 &&
            $c3_rc == 1 &&
            $prx_rc == 0 &&
            $srv_rc == 1 &&
            $srv_out =~ /^SERVER PSK_RESUMED=true$/m &&
            $prx_txt =~ /^CH_HAS_PSK=1$/m &&
            $prx_txt =~ /^SERVER_ALERT level=2 desc=47 encrypted=0$/m &&
            $prx_txt =~ /^PROXY_OK=1$/m &&
            $srv_err =~ /handshake rejected \(HS_TICKET_REPLAY_REJECTED, alert=47\)/
        );
    } else {
        kill('TERM', $srv->{pid});
        $srv_rc = reap_pid($srv->{pid}, 2000);
    }
    ok($ok, "70-test_tls13psk: single-use ticket replay -> HS_TICKET_REPLAY_REJECTED (alert 47)")
        or diag("c1=$c1->{rc} c2=$c2_rc c3=$c3_rc prx=$prx_rc srv=$srv_rc\nprx_out=$prx_txt\nsrv_out=$srv_out\nsrv_err=$srv_err");
}

# =============================================================================
# 3. 70-test_tls13alerts.t (Tests 9..10)
# =============================================================================
{
    my $r = run_proxy_safrssl_case(tag => 'alert_unenc_from_cli', mode => 'alert_unenc_from_cli');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=47 encrypted=0$/m &&
        $r->{prx_out} =~ /^FWD_UNENC_ALERT_TO_SRV=1$/m &&
        $r->{prx_out} =~ /^SERVER_APP_KEY_READY=1$/m &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=10 encrypted=1 epoch=app$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_SESSION_ID_ECHO_MISMATCH, alert=47\)/ &&
        $r->{srv_err} =~ /handshake rejected \(REC_UNEXPECTED_MESSAGE, alert=10\)/
    );
    ok($ok, "70-test_tls13alerts: alert_filter (corrupted ServerHello -> unencrypted client alert 47; encrypted server emits AEAD-verified alert 10)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}\nsrv_err=$r->{srv_err}");
}
{
    my $r = run_proxy_safrssl_case(tag => 'alert_unenc_to_cli', mode => 'alert_unenc_to_cli');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=10 encrypted=1$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(REC_UNEXPECTED_MESSAGE, alert=10\)/
    );
    ok($ok, "70-test_tls13alerts: plaintext unencrypted alert record after valid ServerHello -> client rejects REC_UNEXPECTED_MESSAGE (alert 10)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}\nsrv_err=$r->{srv_err}");
}

# =============================================================================
# 4. 70-test_tlspskext.t (Tests 11..15)
# =============================================================================
{
    # Unknown PSK identity fallback: ticket issued by server A, presented to fresh server B
    my $sess_a = "$tmpdir/pskext_a.sess";
    unlink($sess_a);
    my $srv_a = start_safrssl_server(tag => 'pskext_a', naccept => 1, num_tickets => 1);
    my $ca = run_openssl_client('pskext_ca', $srv_a->{port}, [ '-sess_out', $sess_a ]);
    my $srv_a_rc = reap_pid($srv_a->{pid}, 6000);

    my $ok = 0;
    my ($cb_rc, $prx_rc, $srv_b_rc) = (-1, -1, -1);
    my ($prx_txt, $srv_b_out, $cb_err) = ("", "", "");
    if ($ca->{rc} == 0 && -s $sess_a) {
        my $srv_b = start_safrssl_server(tag => 'pskext_b', naccept => 1, num_tickets => 1);
        my $prx_out = "$tmpdir/pskext_unk_prx.out";
        my $prx_err = "$tmpdir/pskext_unk_prx.err";
        my $prx_pid = spawn_to_files($prx_out, $prx_err, undef,
            $proxy_bin, $srv_b->{port}, $srv_b->{keylog}, 'psk_inspect');
        my $prx_port = wait_for_regex_in_file($prx_out, qr/LISTEN_PORT=(\d+)/, 5000);
        die "[pskext_unk] proxy did not emit LISTEN_PORT" unless defined $prx_port;

        my $cb = run_openssl_client('pskext_cb', $prx_port, [ '-sess_in', $sess_a ]);
        $cb_rc     = $cb->{rc};
        $cb_err    = $cb->{err};
        $prx_rc    = reap_pid($prx_pid, 6000);
        $srv_b_rc  = reap_pid($srv_b->{pid}, 6000);
        $prx_txt   = slurp_file($prx_out);
        $srv_b_out = slurp_file($srv_b->{out});
        $ok = (
            $ca->{rc} == 0 &&
            $srv_a_rc == 0 &&
            $cb_rc == 0 &&
            $prx_rc == 0 &&
            $srv_b_rc == 0 &&
            $prx_txt =~ /^CH_HAS_PSK=1$/m &&
            $prx_txt =~ /^SH_HAS_PSK=0$/m &&
            $prx_txt =~ /^PROXY_OK=1$/m &&
            $srv_b_out =~ /^SERVER PSK_RESUMED=false$/m &&
            $cb->{out} =~ /^SAFRSSL_TLSPROXY_OK$/m
        );
    }
    ok($ok, "70-test_tlspskext: check_psk_in_ch/check_psk_in_sh unknown PSK identity falls back cleanly to PQ certificate auth")
        or diag("ca=$ca->{rc} sa=$srv_a_rc cb=$cb_rc prx=$prx_rc sb=$srv_b_rc\nprx_out=$prx_txt\nsrv_b_out=$srv_b_out\ncb_err=$cb_err");
}
{
    my $r = run_psk_mutation_case('psk_trunc_ch', 'psk_trunc_ch');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=50 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_err} =~ /handshake rejected \(HS_DECODE_ERROR, alert=50\)/
    );
    ok($ok, "70-test_tlspskext: truncated ClientHello pre_shared_key extension -> HS_DECODE_ERROR (alert 50)")
        or diag("c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nsrv_err=$r->{srv_err}");
}
{
    my $r = run_proxy_safrssl_case(tag => 'pskext_unsolicited_sh', mode => 'pskext_unsolicited_sh');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=110 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_UNSUPPORTED_EXTENSION, alert=110\)/
    );
    ok($ok, "70-test_tlspskext: unsolicited ServerHello pre_shared_key on non-PSK handshake -> HS_UNSUPPORTED_EXTENSION (alert 110)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}");
}
{
    my $r = run_proxy_safrssl_case(tag => 'pskext_in_ee', mode => 'pskext_in_ee');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=47 encrypted=1$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_ILLEGAL_PARAMETER, alert=47\)/
    );
    ok($ok, "70-test_tlspskext: prohibited pre_shared_key in AEAD EncryptedExtensions -> HS_ILLEGAL_PARAMETER (alert 47)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}");
}
{
    # SafrSSL#60 A5: malformed 4-byte ServerHello pre_shared_key on a real PSK-offering handshake -> RFC 8446 §6.2 decode_error (alert 50)
    my $r = run_psk_mutation_case('pskext_bad_sh_len', 'pskext_bad_sh_len');
    my $ok = (
        $r->{c1_rc} == 0 &&
        $r->{has_sess} == 1 &&
        $r->{c2_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CH_HAS_PSK=1$/m &&
        $r->{prx_out} =~ /^SH_HAS_PSK=1$/m &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=50 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m
    );
    ok($ok, "70-test_tlspskext: malformed 4-byte ServerHello pre_shared_key on PSK-offering handshake -> decode_error (alert 50)")
        or diag("c2=$r->{c2_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nc2_err=$r->{c2_err}\nsrv_err=$r->{srv_err}");
}

# =============================================================================
# 5. 70-test_sslextension.t (Tests 16..22)
# =============================================================================
{
    # Positive control: OpenSSL 4.1.1 sends non-core extensions in ClientHello and completes PQ 1-RTT;
    # plus server accepts unassigned 0xFEFE extension in ClientHello without rejecting ClientHello.
    my $srv1 = start_safrssl_server(tag => 'ext_unk_ossl', naccept => 1);
    my $p1_out = "$tmpdir/ext_unk_ossl_prx.out";
    my $p1_err = "$tmpdir/ext_unk_ossl_prx.err";
    my $p1_pid = spawn_to_files($p1_out, $p1_err, undef,
        $proxy_bin, $srv1->{port}, $srv1->{keylog}, 'psk_inspect');
    my $p1_port = wait_for_regex_in_file($p1_out, qr/LISTEN_PORT=(\d+)/, 5000);
    die "[ext_unk_ossl] proxy did not emit LISTEN_PORT" unless defined $p1_port;

    my $co = run_openssl_client('ext_unk_ossl_c', $p1_port, [ '-status' ]);
    my $p1_rc = reap_pid($p1_pid, 6000);
    my $s1_rc = reap_pid($srv1->{pid}, 6000);
    my $p1_txt = slurp_file($p1_out);

    my $r2 = run_proxy_safrssl_case(tag => 'ext_unknown_ch_srv', mode => 'ext_unknown_ch_srv');
    my $ok = (
        $co->{rc} == 0 &&
        $p1_rc == 0 &&
        $s1_rc == 0 &&
        $p1_txt =~ /^CH_HAS_NONCORE_EXT=1$/m &&
        $p1_txt =~ /^PROXY_OK=1$/m &&
        $co->{out} =~ /^SAFRSSL_TLSPROXY_OK$/m &&
        $r2->{prx_rc} == 0 &&
        $r2->{cli_rc} == 1 &&
        $r2->{srv_rc} == 1 &&
        $r2->{prx_out} =~ /^SRV_ACCEPTED_UNKNOWN_CH_EXT=1$/m &&
        $r2->{prx_out} =~ /^PROXY_OK=1$/m
    );
    ok($ok, "70-test_sslextension: unknown non-critical ClientHello extensions ignored cleanly (OpenSSL live + 0xFEFE)")
        or diag("co=$co->{rc} p1=$p1_rc s1=$s1_rc p1_out=$p1_txt\nr2_cli=$r2->{cli_rc} r2_prx=$r2->{prx_rc} r2_srv=$r2->{srv_rc} r2_out=$r2->{prx_out}");
}
{
    my $r = run_proxy_safrssl_case(tag => 'ext_dup_ch', mode => 'ext_dup_ch');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^SERVER_ALERT level=2 desc=47 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{srv_err} =~ /handshake rejected \(HS_DUPLICATE_EXTENSION, alert=47\)/
    );
    ok($ok, "70-test_sslextension: inject_duplicate_extension_clienthello -> HS_DUPLICATE_EXTENSION (alert 47)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nsrv_err=$r->{srv_err}");
}
{
    my $r = run_proxy_safrssl_case(tag => 'ext_dup_sh', mode => 'ext_dup_sh');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=47 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_DUPLICATE_EXTENSION, alert=47\)/
    );
    ok($ok, "70-test_sslextension: inject_duplicate_extension_serverhello -> HS_DUPLICATE_EXTENSION (alert 47)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}");
}
{
    my $r = run_proxy_safrssl_case(tag => 'ext_unsolicited_sh', mode => 'ext_unsolicited_sh');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=110 encrypted=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_UNSUPPORTED_EXTENSION, alert=110\)/
    );
    ok($ok, "70-test_sslextension: UNKNOWN_SERVER_HELLO_TLS13 (unknown 0xFEFE in ServerHello -> HS_UNSUPPORTED_EXTENSION, alert 110)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}");
}
{
    my $r = run_proxy_safrssl_case(tag => 'ext_unsolicited_ee_unknown', mode => 'ext_unsolicited_ee_unknown');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=110 encrypted=1$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_UNSUPPORTED_EXTENSION, alert=110\)/
    );
    ok($ok, "70-test_sslextension: unknown 0xFEFE in AEAD EncryptedExtensions -> HS_UNSUPPORTED_EXTENSION (alert 110)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}");
}
{
    my $r = run_proxy_safrssl_case(tag => 'ext_unsolicited_ee_alpn', mode => 'ext_unsolicited_ee_alpn');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=110 encrypted=1$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_UNSUPPORTED_EXTENSION, alert=110\)/
    );
    ok($ok, "70-test_sslextension: unsolicited ALPN in AEAD EncryptedExtensions -> HS_UNSUPPORTED_EXTENSION (alert 110)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}");
}
{
    # SafrSSL#60 B3: exact live UNSOLICITED_SERVER_NAME_TLS13 control (s_client -noservername -verify_hostname safrssl.local + server_name 0x0000 in EE -> alert 110)
    my $r = run_proxy_safrssl_case(tag => 'ext_unsolicited_ee_sni', mode => 'ext_unsolicited_ee_sni', no_servername => 1, verify_hostname => 'safrssl.local');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^CLIENT_ALERT level=2 desc=110 encrypted=1$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_UNSUPPORTED_EXTENSION, alert=110\)/
    );
    ok($ok, "70-test_sslextension: UNSOLICITED_SERVER_NAME_TLS13 (unsolicited server_name in AEAD EE -> HS_UNSUPPORTED_EXTENSION, alert 110)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}");
}

# =============================================================================
# 6. CLI -num_tickets boundary & harness controls (Tests 23..28)
# =============================================================================
sub run_cli_expect_fail {
    my ($tag, $expected_re, @cmd) = @_;
    my $out = "$tmpdir/neg_${tag}.out";
    my $err = "$tmpdir/neg_${tag}.err";
    my $pid = spawn_to_files($out, $err, undef, @cmd);
    my $rc  = reap_pid($pid, 5000);
    my $etxt = slurp_file($err);
    my $matched = ($rc == 1 && ($etxt =~ $expected_re)) ? 1 : 0;
    return ($matched, "rc=$rc err=$etxt");
}

{
    my ($ok, $d) = run_cli_expect_fail('nt_missing', qr/s_server: -num_tickets requires a count between 0 and 8/,
        $safrssl_bin, 's_server', '-accept', '127.0.0.1:0', '-cert', $cert_pem, '-key', $key_pem, '-num_tickets');
    ok($ok, "Negative CLI: s_server rejects missing -num_tickets argument") or diag($d);
}
{
    my ($ok, $d) = run_cli_expect_fail('nt_high', qr/s_server: -num_tickets must be between 0 and 8/,
        $safrssl_bin, 's_server', '-accept', '127.0.0.1:0', '-cert', $cert_pem, '-key', $key_pem, '-num_tickets', '9');
    ok($ok, "Negative CLI: s_server rejects -num_tickets 9 (> 8)") or diag($d);
}
{
    my ($ok, $d) = run_cli_expect_fail('nt_neg', qr/^safrssl s_server: Invalid non-negative integer '-1'$/m,
        $safrssl_bin, 's_server', '-accept', '127.0.0.1:0', '-cert', $cert_pem, '-key', $key_pem, '-num_tickets', '-1');
    ok($ok, "Negative CLI: s_server rejects -num_tickets -1 with exact Invalid non-negative integer diagnostic") or diag($d);
}
{
    # Positive boundary control: explicit -num_tickets 0 emits 0 NewSessionTicket records
    my $r = run_proxy_safrssl_case(tag => 'nt_zero_pos', mode => 'nst_count_check', num_tickets => 0);
    my $ok = (
        $r->{cli_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /^NST_COUNT=0$/m &&
        $r->{prx_out} =~ /^NST_DISTINCT_NONCES=0$/m &&
        $r->{prx_out} =~ /^NST_BAD_NONCE_SHAPE=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_out} =~ /^SAFRSSL_TLSPROXY_OK$/m
    );
    ok($ok, "Positive CLI boundary: explicit -num_tickets 0 emits 0 NewSessionTicket records")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\nsrv_err=$r->{srv_err}\ncli_err=$r->{cli_err}");
}
{
    # Positive boundary control: explicit -num_tickets 8 emits 8 distinct NewSessionTicket records with 8 unique nonces
    my $r = run_proxy_safrssl_case(tag => 'nt_eight_pos', mode => 'nst_count_check', num_tickets => 8);
    my $age_lines = () = ($r->{prx_out} =~ /^NST_AGE_ADD\[[0-7]\]=[0-9a-f]{8}$/mg);
    my $ok = (
        $r->{cli_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /^NST_COUNT=8$/m &&
        $r->{prx_out} =~ /^NST_DISTINCT_NONCES=8$/m &&
        $r->{prx_out} =~ /^NST_BAD_NONCE_SHAPE=0$/m &&
        $age_lines == 8 &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_out} =~ /^SAFRSSL_TLSPROXY_OK$/m
    );
    ok($ok, "Positive CLI boundary: explicit -num_tickets 8 emits 8 NewSessionTicket records with 8 distinct nonces and 32-bit ticket_age_add")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc} age_lines=$age_lines\nprx_out=$r->{prx_out}\nsrv_err=$r->{srv_err}\ncli_err=$r->{cli_err}");
}
{
    # SafrSSL#60 A2: live timeout control (both sleeping child and SIGTERM-catching child exiting 1 return -255, never 1)
    my $sigsegv = decode_wait_status(11);
    my $sigabrt = decode_wait_status(6);
    my $ok0     = decode_wait_status(0);
    my $ok1     = decode_wait_status(1 << 8);
    my $t1_pid  = spawn_to_files("$tmpdir/to1.out", "$tmpdir/to1.err", undef, 'perl', '-e', 'sleep 5');
    my $t1_rc   = reap_pid($t1_pid, 80);
    my $t2_pid  = spawn_to_files("$tmpdir/to2.out", "$tmpdir/to2.err", undef, 'perl', '-e', '$SIG{TERM}=sub{exit 1}; sleep 5');
    my $t2_rc   = reap_pid($t2_pid, 80);
    my $ok = ($sigsegv == -139 && $sigabrt == -134 && $ok0 == 0 && $ok1 == 1 && $t1_rc == -255 && $t2_rc == -255);
    ok($ok, "Harness control: reap_pid returns -255 on real timeouts (incl. SIGTERM-catching exit 1) and decode_wait_status distinguishes signals")
        or diag("sigsegv=$sigsegv sigabrt=$sigabrt ok0=$ok0 ok1=$ok1 t1_rc=$t1_rc t2_rc=$t2_rc");
}
{
    # SafrSSL#60 B3: conflicting -noservername + -servername fails closed
    my ($ok, $d) = run_cli_expect_fail('nosni_conflict', qr/^safrssl s_client: -noservername cannot be combined with -servername$/m,
        $safrssl_bin, 's_client', '-connect', '127.0.0.1:4433', '-noservername', '-servername', 'safrssl.local');
    ok($ok, "Negative CLI: s_client rejects conflicting -noservername and -servername flags") or diag($d);
}
{
    # SafrSSL#60 B3: -noservername suppresses wire SNI while preserving strict peer-certificate hostname verification
    my $r = run_proxy_safrssl_case(tag => 'nosni_wrong_host', mode => 'healthy', no_servername => 1, verify_hostname => 'wrong.example');
    my $ok = (
        $r->{cli_rc} == 1 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 1 &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_err} =~ /handshake failed \(HS_PKIX_ERROR, alert=42\)/ &&
        $r->{srv_err} =~ /handshake rejected \(HS_PEER_FATAL_ALERT, alert=42\)/
    );
    ok($ok, "Negative B3: s_client -noservername -verify_hostname wrong.example enforces peer hostname verification (HS_PKIX_ERROR, alert 42)")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_err=$r->{cli_err}\nsrv_err=$r->{srv_err}");
}
{
    # SafrSSL#60 A-C3-1: discriminating positive control for -noservername -verify_hostname safrssl.local (suppresses wire SNI while authenticating safrssl.local cert & exchanging app data)
    my $r = run_proxy_safrssl_case(tag => 'nosni_good_host', mode => 'psk_inspect', no_servername => 1, verify_hostname => 'safrssl.local');
    my $ok = (
        $r->{cli_rc} == 0 &&
        $r->{prx_rc} == 0 &&
        $r->{srv_rc} == 0 &&
        $r->{prx_out} =~ /^CH_HAS_SNI=0$/m &&
        $r->{prx_out} =~ /^PROXY_OK=1$/m &&
        $r->{cli_out} =~ /Peer certificate verified: true/ &&
        $r->{cli_out} =~ /^SAFRSSL_TLSPROXY_OK$/m
    );
    ok($ok, "Positive A-C3-1: s_client -noservername -verify_hostname safrssl.local suppresses wire SNI (CH_HAS_SNI=0) and completes authenticated app-data exchange")
        or diag("cli=$r->{cli_rc} prx=$r->{prx_rc} srv=$r->{srv_rc}\nprx_out=$r->{prx_out}\ncli_out=$r->{cli_out}\ncli_err=$r->{cli_err}\nsrv_err=$r->{srv_err}");
}
