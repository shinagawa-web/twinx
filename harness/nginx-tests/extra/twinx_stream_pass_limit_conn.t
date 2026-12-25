#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl stream stream_limit_conn stream_pass stream_ssl/)
	->has(qw/socket_ssl/)->has_daemon('openssl')->plan(9);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        location / {
            return 200 served;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    limit_conn_zone  $server_port  zone=conn:1m;
    limit_conn       conn 1;

    server {
        listen  127.0.0.1:8081;
        pass    127.0.0.1:8080;
    }

    server {
        listen  127.0.0.1:8082;
        pass    127.0.0.1:8443;
    }

    server {
        listen  127.0.0.1:8083 ssl;
        pass    127.0.0.1:8080;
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
	or die "Can't create certificate: $!\n";

$t->run();

check(8081, 0, 'pass');
check(8082, 1, 'pass to ssl');
check(8083, 1, 'ssl pass');

sub check {
	my ($port, $ssl, $name) = @_;

	my ($s, $r) = get($port, $ssl);
	like($r, qr/served/, "$name - first served");

	(undef, $r) = get($port, $ssl);
	is($r, '', "$name - second refused");

	close $s if $s;

	for (1 .. 30) {
		(undef, $r) = get($port, $ssl);
		last if $r;
		select undef, undef, undef, 0.1;
	}

	like($r, qr/served/, "$name - served after close");
}

sub get {
	my ($port, $ssl) = @_;
	my ($s, $r) = (undef, '');

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{ALRM} = sub { die "timeout\n" };

	eval {
		alarm(8);

		my %args = (Proto => 'tcp', PeerAddr => '127.0.0.1:' . port($port));
		$s = $ssl
			? IO::Socket::SSL->new(%args,
				SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE())
			: IO::Socket::INET->new(%args);

		if ($s) {
			$s->syswrite("GET / HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a");

			while ($r !~ /served/) {
				$s->sysread($r, 1024, length $r) or last;
			}
		}

		alarm(0);
	};
	alarm(0);

	return ($s, $r);
}
