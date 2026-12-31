#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3 rewrite cryptx/)
	->has(qw/socket_ssl/)->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_protocols TLSv1.3;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic default_server;
        server_name  other.example;

        return 200 "default [$ssl_server_name]";
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  *.wild.example;

        return 200 "wild [$ssl_server_name]";
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  verify.example;

        ssl_verify_client optional_no_ca;

        return 200 "verify [$ssl_server_name]";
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
	or die "Can't create certificate: $!\n";

$t->plan(7)->run();

for my $name ('a.wild.example', '.wild.example', 'a..wild.example',
	'A.Wild.Example.', '.Wild.Example.')
{
	is(h3($name, 'a.wild.example'), "200 wild [$name]", "name - $name");
}

is(h3('a..wild.example', 'verify.example'), '200 verify [a..wild.example]',
	'host of a server that verifies, name not valid as a host');
like(h3('.wild.example', 'verify.example'), qr/^421 /,
	'host of a server that verifies, another name');

sub h3 {
	my ($name, $host) = @_;
	my $s = Test::Nginx::HTTP3->new(8980, sni => $name) or return '';
	my $sid = $s->new_stream({ host => $host });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return join ' ', $headers->{headers}->{':status'} // '',
		join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' } @$frames;
}
