#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi cache secure_link/);
my $d = $t->testdir();
my $f = "$d/test.conf";

$t->write_file('error.log', '');
$t->write_file('cache.conf', "\n\nproxy_cache Z;\n\n");
$t->write_file('http.conf', "\nhttp {\n    server {\n        proxy_cache Z;\n    }\n\n}\n\n");
$t->write_file('secret.conf', "\n\nsecure_link \$arg_h;\nsecure_link_secret s;\n\n");

my $mixed = '"secure_link_secret" cannot be mixed with "secure_link" and "secure_link_md5"';
my $ok = 'test is successful';

my @cases = (
	['proxy_cache in a server', server("proxy_cache Z;\n\n"),
		"\"proxy_cache\" zone \"Z\" is unknown in $f:8"],
	['fastcgi_cache in a location', server("location / {\n    fastcgi_cache Z;\n}\n"),
		"\"fastcgi_cache\" zone \"Z\" is unknown in $f:9"],
	['scgi_cache in http', "events { }\nhttp {\n    scgi_cache Z;\n    server {\n    }\n\n}\n",
		"\"scgi_cache\" zone \"Z\" is unknown in $f:7"],
	['uwsgi_cache in a server', server("uwsgi_cache Z;\n\n"),
		"\"uwsgi_cache\" zone \"Z\" is unknown in $f:8"],
	['proxy_cache in an included file', server("include cache.conf;\n"),
		"\"proxy_cache\" zone \"Z\" is unknown in $f:7"],
	['proxy_cache in an included file, http on one line', "events { }\nhttp { server { include cache.conf; } }\n",
		"\"proxy_cache\" zone \"Z\" is unknown in $f:2"],
	['http in an included file', "events { }\ninclude http.conf;\n",
		"\"proxy_cache\" zone \"Z\" is unknown in $d/http.conf:7"],
	['secure_link_secret and secure_link in a location',
		server("location / {\n    secure_link_secret s;\n    secure_link \$arg_h;\n}\n"),
		"$mixed in $f:10"],
	['secure_link_secret and secure_link_md5 in a location',
		server("location / {\n    secure_link_md5 \$uri;\n    secure_link_secret s;\n}\n"),
		"$mixed in $f:10"],
	['secure_link_secret and secure_link in an included file',
		server("location / {\n    include secret.conf;\n}\n"),
		"$mixed in $f:9"],
	['secure_link_secret in a location, secure_link in its server',
		accepted("secure_link \$arg_h;\nlocation / {\n    secure_link_secret s;\n}\n"), $ok],
	['secure_link in a location, secure_link_secret in its server',
		accepted("secure_link_secret s;\nlocation / {\n    secure_link \$arg_h;\n}\n"), $ok],
);

$t->plan(scalar @cases);

is(said($t, $_->[1]), $_->[2], $_->[0]) for @cases;

sub server {
	my ($text) = @_;
	return "events { }\nhttp {\n    server {\n        listen 127.0.0.1:8080;\n${text}    }\n}\n";
}

sub accepted {
	my ($text) = @_;
	return "%%TEST_GLOBALS%%\nevents { }\nhttp {\n%%TEST_GLOBALS_HTTP%%\n"
		. "server {\nlisten 127.0.0.1:8080;\n$text}\n}\n";
}

sub said {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return $1 if $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m;
	return $err =~ /(test is successful)/ ? $1 : $err;
}
