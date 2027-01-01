#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @cuts = (
	[8081, undef, 'no cut'],
	[8082, 2, 'cut inside the header'],
	[8083, 5, 'cut after the header'],
	[8084, 20, 'cut inside the record'],
);

my $t = Test::Nginx->new()->has(qw/http http_ssl rewrite/)
	->has_daemon('openssl')->plan(6 * @cuts);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_protocols TLSv1.3;
        ssl_early_data on;
        ssl_conf_command Options KTLS;

        location / {
            return 200 "early:$ssl_early_data:";
        }

        location /big {
            sendfile on;
            add_header X-Early "early:$ssl_early_data:";
        }
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->write_file('request', "GET / HTTP/1.1\r\nHost: localhost\r\n"
	. "Connection: close\r\n\r\n");

my $big = join('', map { sprintf('%07d', $_) } 1 .. 40000);
$t->write_file('big', $big);
$t->write_file('first', "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n");

for (@cuts) {
	my ($port, $cut) = @$_;
	$t->run_daemon(\&cutter, port($port), port(8443), $cut);
}

$t->run();

$t->waitforsocket('127.0.0.1:' . port($_->[0])) for @cuts;

for (@cuts) {
	my ($port, undef, $name) = @$_;

	client($d, 8443, "-sess_out $d/session <$d/request");
	my $r = client($d, $port,
		"-sess_in $d/session -early_data $d/request </dev/null");

	like($r, qr/Early data was accepted/, "$name, early data accepted");
	like($r, qr!HTTP/1.1 200 .*early:1:!s, "$name, answer");

	# a large file goes to the kernel, which then reads the next request

	client($d, 8443, "-sess_out $d/session <$d/request");
	my $before = tls_stat();
	$r = client($d, $port, "-sess_in $d/session -early_data $d/first -quiet",
		"(sleep 1; cat $d/request) | ");
	my $after = tls_stat();

	my ($head, $rest) = $r =~ /(HTTP.*?)\r\n\r\n(.*)/s;
	ok(($head // '') =~ /early:1:/ && substr($rest, 0, length $big) eq $big,
		"$name, large file");
	like(substr($rest // '', length $big), qr!^HTTP/1.1 200 .*early:!s,
		"$name, request after the large file");

	SKIP: {
		skip 'no Linux KTLS', 2 unless -r '/proc/net/tls_stat';
		cmp_ok($after->{$_} - $before->{$_}, '>', 0, "$name, $_ rose")
			for qw/TlsTxSw TlsRxSw/;
	}
}

sub tls_stat {
	open my $fh, '<', '/proc/net/tls_stat' or return {};
	return { map { /^(\w+)\s+(\d+)/ } <$fh> };
}

sub client {
	my ($dir, $port, $args, $input) = @_;
	$input //= '';
	return `${input}timeout 8 openssl s_client -connect 127.0.0.1:${\port($port)} -servername localhost -tls1_3 -ign_eof $args 2>&1`;
}

sub cutter {
	my ($port, $to, $cut) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my ($flight, $early) = ('');
		while (!defined($early = early_record($flight))) {
			$client->sysread($flight, 65536, length $flight) or last;
		}
		next unless defined $early;

		my $s = IO::Socket::INET->new(
			Proto => 'tcp',
			PeerAddr => "127.0.0.1:$to"
		)
			or next;

		if (defined $cut) {
			$s->syswrite(substr($flight, 0, $early + $cut, ''));
			select undef, undef, undef, 0.3;
		}
		$s->syswrite($flight);

		relay($client, $s);
	}
}

sub early_record {
	my ($flight) = @_;
	my $pos = 0;
	while (length($flight) >= $pos + 5) {
		my ($type, $len) = unpack("x${pos}Cx2n", $flight);
		return if length($flight) < $pos + 5 + $len;
		return $pos if $type == 0x17;
		$pos += 5 + $len;
	}
	return;
}

sub relay {
	my ($client, $s) = @_;
	my $select = IO::Select->new($client, $s);
	while (my @ready = $select->can_read(10)) {
		for my $from (@ready) {
			$from->sysread(my $buf, 65536) or return;
			($from == $client ? $s : $client)->syswrite($buf);
		}
	}
}
