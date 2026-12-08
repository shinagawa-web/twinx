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

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy/)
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
        ssl_session_cache shared:SSL:1m;

        location / {
            return 200 "reused:$ssl_session_reused:$ssl_protocol";
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /k12 {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_protocols TLSv1.2;
            proxy_ssl_session_reuse on;
            proxy_ssl_conf_command Options KTLS;
        }

        location /k13 {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_session_reuse on;
            proxy_ssl_conf_command Options KTLS;
        }

        location /u12 {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_protocols TLSv1.2;
            proxy_ssl_session_reuse on;
        }

        location /u13 {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_session_reuse on;
        }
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

$t->try_run('no proxy_ssl_conf_command')->plan(8);

for my $case (['k12', 'TLSv1.2', 'ktls'], ['k13', 'TLSv1.3', 'ktls'],
	['u12', 'TLSv1.2', 'plain'], ['u13', 'TLSv1.3', 'plain'])
{
	my ($loc, $proto, $name) = @$case;

	is(fetch("/$loc"), "reused:.:$proto", "$name $proto first not reused");
	is(fetch("/$loc"), "reused:r:$proto", "$name $proto second reused");
}

sub fetch {
	my ($uri) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080),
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
