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
	->has(qw/http http_ssl rewrite stream stream_ssl stream_return/)
	->has(qw/stream_map/)->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate      default.crt;
    ssl_certificate_key  default.key;

    server {
        listen       127.0.0.1:8443 ssl default_server;
        server_name  other.example;

        return 200 "http [$ssl_server_name]";
    }

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  *.wild.example;

        ssl_certificate      wild.crt;
        ssl_certificate_key  wild.key;

        return 200 "http [$ssl_server_name]";
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map $ssl_server_name $cert {
        default        default;
        ~*^a?\.wild\.  wild;
    }

    ssl_certificate      default.crt;
    ssl_certificate_key  default.key;

    server {
        listen       127.0.0.1:8444 ssl default_server;
        server_name  other.example;

        return       "default [$ssl_server_name]";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  *.wild.example;

        ssl_certificate      wild.crt;
        ssl_certificate_key  wild.key;

        return       "wild [$ssl_server_name]";
    }

    server {
        listen       127.0.0.1:8445 ssl;

        ssl_certificate      $cert.crt;
        ssl_certificate_key  $cert.key;

        return       "variable [$ssl_server_name]";
    }
}

EOC

$t->write_file('openssl.conf', <<EOC);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOC

my $d = $t->testdir();

for my $name ('default', 'wild') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->run()->plan(20);

for my $case (
	['a.wild.example', 'wild'],
	['.wild.example', 'wild'],
	['a..wild.example', 'default'],
	['.', 'default'],
	['A.Wild.Example.', 'wild'],
	['.Wild.Example.', 'wild'],
) {
	my ($name, $server) = @$case;
	is(get(8443, $name), "$server: http [$name]", "http - $name");
	is(get(8444, $name), "$server: $server [$name]", "stream - $name");
	is(get(8445, $name),
		($name =~ /^a?\.wild\./i ? 'wild' : 'default')
		. ": variable [$name]", "stream, certificate by name - $name");
}

is(get(8443), 'default: http []', 'http - no name');
is(get(8444), 'default: default []', 'stream - no name');

sub get {
	my ($port, $name) = @_;
	my $sni = defined $name ? "-servername '$name'" : '-noservername';
	my $out = `printf 'GET / HTTP/1.0\\r\\nHost: a\\r\\n\\r\\n' | openssl s_client -connect 127.0.0.1:@{[port($port)]} $sni -ign_eof 2>&1`;
	my ($cert) = $out =~ /^subject=.*?CN ?= ?(\w+)/m;
	my ($body) = $out =~ /((?:default|wild|variable|http) \[.*?\])/;
	return ($cert || 'none') . ': ' . ($body || 'none');
}
