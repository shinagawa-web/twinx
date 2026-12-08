#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy stream stream_ssl/)
	->has_daemon('openssl');

plan(skip_all => 'no Linux KTLS') unless -r '/proc/net/tls_stat';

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
        ssl_protocols TLSv1.2 TLSv1.3;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /k12/ {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_protocols TLSv1.2;
            proxy_ssl_conf_command Options KTLS;
        }

        location /k13/ {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_conf_command Options KTLS;
        }

        location /u12/ {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_protocols TLSv1.2;
        }

        location /u13/ {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_protocols TLSv1.3;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen      127.0.0.1:8081;
        proxy_pass  127.0.0.1:8443;
        proxy_ssl   on;
        proxy_ssl_conf_command Options KTLS;
    }

    server {
        listen      127.0.0.1:8082;
        proxy_pass  127.0.0.1:8443;
        proxy_ssl   on;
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

my $big = join('', map { sprintf('%07d', $_) } 1 .. 30000);
$t->write_file('big.html', $big);

$t->try_run('no proxy_ssl_conf_command')->plan(15);

for my $case (['12', 'TLS 1.2'], ['13', 'TLS 1.3']) {
	my ($v, $name) = @$case;

	my $before = tls_stat();
	my $body = fetch(8080, "/k$v/big.html");
	my $after = settle($before);

	ok(defined $body && $body eq $big, "$name proxy_ssl ktls body");
	cmp_ok(delta($before, $after, 'TlsTxSw'), '>', 0, "$name TlsTxSw rose");
	cmp_ok(delta($before, $after, 'TlsRxSw'), '>', 0, "$name TlsRxSw rose");

	$before = tls_stat();
	my $plain = fetch(8080, "/u$v/big.html");
	$after = settle($before);

	ok(defined $plain && defined $body && $plain eq $body,
		"$name proxy_ssl responses identical");
	is(join(',', map { delta($before, $after, $_) } qw/TlsTxSw TlsRxSw/),
		'0,0', "$name proxy_ssl no KTLS counters without option");
}

my $before = tls_stat();
my $body = fetch(8081, '/big.html');
my $after = settle($before);

ok(defined $body && $body eq $big, 'stream proxy_ssl ktls body');
cmp_ok(delta($before, $after, 'TlsTxSw'), '>', 0, 'stream TlsTxSw rose');
cmp_ok(delta($before, $after, 'TlsRxSw'), '>', 0, 'stream TlsRxSw rose');

$before = tls_stat();
my $plain = fetch(8082, '/big.html');
$after = settle($before);

ok(defined $plain && defined $body && $plain eq $body,
	'stream proxy_ssl responses identical');
is(join(',', map { delta($before, $after, $_) } qw/TlsTxSw TlsRxSw/),
	'0,0', 'stream proxy_ssl no KTLS counters without option');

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

sub settle {
	my ($before) = @_;
	my $stat = tls_stat();
	for (1 .. 50) {
		last if delta($before, $stat, 'TlsCurrTxSw') <= 0
			&& delta($before, $stat, 'TlsCurrRxSw') <= 0;
		select undef, undef, undef, 0.1;
		$stat = tls_stat();
	}
	return $stat;
}

sub fetch {
	my ($port, $uri) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port),
	) or return undef;
	print $s "GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n";
	my $buf = '';
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(8);
		while ($s->sysread($buf, 65536, length $buf)) {}
	};
	alarm(0);
	close $s;
	my ($head, $content) = split /\r\n\r\n/, $buf, 2;
	return undef unless defined $head && $head =~ m!^HTTP/1\.\d 200!;
	return $content;
}
