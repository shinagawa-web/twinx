#!/usr/bin/perl

use warnings;
use strict;

use IO::Select;
use IPC::Open3;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl/)
	->has_daemon('openssl');

plan(skip_all => 'no Linux KTLS') unless -r '/proc/net/tls_stat';
plan(skip_all => 'the kernel cannot change the keys')
	unless exists tls_stat()->{TlsRxRekeyOk};

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_protocols TLSv1.3;
    sendfile on;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;
        ssl_conf_command Options KTLS;
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->write_file('index.html', 'SEE-THIS');
$t->write_file('big.html', 'x' x (300 << 10) . 'SEE-THIS');

my @cases = (
	['TLS_AES_128_GCM_SHA256', 'k', 'AES-128-GCM KeyUpdate'],
	['TLS_AES_256_GCM_SHA384', 'K', 'AES-256-GCM KeyUpdate requested'],
	['TLS_CHACHA20_POLY1305_SHA256', 'K',
		'ChaCha20 KeyUpdate requested'],
);

$t->try_run('no ssl_conf_command')->plan(4 * @cases);

my $kernel = `uname -r`;
chomp $kernel;
diag("kernel $kernel");

for my $case (@cases) {
	my ($suite, $command, $name) = @$case;

	my $before = tls_stat();
	my $out = exchange(port(8443), $suite, $command);
	my $after = tls_stat();

	diag(join ' ', map { "$_=" . delta($before, $after, $_) }
		grep { /Rekey|Sw$|Decrypt/ } sort keys %$after);

	my @bodies = $out =~ /SEE-THIS/g;
	like($out, qr/KEYUPDATE/, "$name sent");
	is(scalar @bodies, 2, "$name both responses");

	my @answers = $out =~ /^<<< .*KeyUpdate/mg;
	my $requested = $command eq 'K';
	is(scalar @answers, $requested ? 1 : 0,
		$requested ? "$name answered" : "$name not answered");
	cmp_ok(delta($before, $after, 'TlsRxSw'), '>', 0, "$name on KTLS");
}

sub tls_stat {
	my %stat;
	open my $fh, '<', '/proc/net/tls_stat' or return \%stat;
	while (<$fh>) {
		$stat{$1} = $2 if /^(\w+)\s+(\d+)/;
	}
	close $fh;
	return \%stat;
}

sub delta {
	my ($before, $after, $key) = @_;
	return ($after->{$key} // 0) - ($before->{$key} // 0);
}

sub exchange {
	my ($port, $suite, $command) = @_;
	my $limit = 30;

	my $pid = open3(my $in, my $out, undef, 'openssl', 's_client',
		'-connect', "127.0.0.1:$port", '-tls1_3', '-msg',
		'-ciphersuites', $suite, '-servername', 'localhost');

	my $host = "HTTP/1.1\r\nHost: localhost\r\n";
	my @steps = (
		[qr/^<<< .*, Finished$/m, "GET /big.html $host\r\n"],
		[qr/SEE-THIS/, "$command\n"],
		[qr/KEYUPDATE/, "GET /index.html ${host}Connection: close\r\n\r\n"],
	);

	local $SIG{PIPE} = 'IGNORE';
	my $select = IO::Select->new($out);
	my $deadline = time() + $limit;
	my $output = '';

	while (1) {
		my $left = $deadline - time();
		if ($left <= 0 || !$select->can_read($left)) {
			kill 'KILL', $pid;
			waitpid($pid, 0);
			die "s_client $suite did not end in $limit s:\n$output";
		}
		last unless sysread($out, $output, 4096, length $output);
		while (@steps && $output =~ $steps[0][0]) {
			syswrite($in, (shift @steps)->[1]);
		}
	}

	waitpid($pid, 0);
	return $output;
}
