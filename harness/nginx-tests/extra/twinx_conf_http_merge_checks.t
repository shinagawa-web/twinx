#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use Digest::MD5 qw/ md5_base64 md5_hex /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi cache secure_link/);
my $d = $t->testdir();
my $f = "$d/test.conf";

$t->write_file('error.log', '');

my $both = "secure_link \$arg_h;\nsecure_link_secret s;\n";
my $md5 = "secure_link_md5 \$uri;\nsecure_link_secret s;\n";
my $zone = "proxy_cache_path %%TESTDIR%%/cache keys_zone=K:1m;\n";
my $mixed = '"secure_link_secret" cannot be mixed with "secure_link" and "secure_link_md5"';
my $ok = 'test is successful';

my @cases = (
	['secure_link and its secret in http, no server', $both, $ok],
	['secure_link and its secret in http, inherited', $both . server(''), $ok],
	['secure_link_md5 and secure_link_secret in http, inherited', $md5 . server(''), $ok],
	['secure_link and its secret in http, secret in the server',
		$both . server("secure_link_secret t;\n"), $ok],
	['secure_link and its secret in http, secure_link in the server',
		$both . server("secure_link \$arg_s;\n"), $ok],
	['secure_link and its secret in http, secret in a location',
		$both . server("location / {\nsecure_link_secret t;\n}\n"), $ok],
	['secure_link and its secret in a server, secret in its location',
		server($both . "location / {\nsecure_link_secret t;\n}\n"), $mixed],
	['secure_link and its secret in a server, no location', server($both), $mixed],
);

for my $m (qw/proxy fastcgi scgi uwsgi/) {
	my $unknown = "\"${m}_cache\" zone \"Z\" is unknown";
	my $zero = 'zero size shared memory zone "Z"';
	my $cache = "${m}_cache Z;\n";
	(my $path = $zone) =~ s/proxy/$m/;

	push @cases,
		["${m}_cache in http, no server", $cache, $zero],
		["${m}_cache in http, inherited", $cache . server(''), $unknown],
		["${m}_cache in http, off in the server", $cache . server("${m}_cache off;\n"), $zero];
	next if $m ne 'proxy';

	push @cases,
		['proxy_cache in http, a known zone in the server',
			$path . $cache . server("proxy_cache K;\n"), $zero],
		['proxy_cache in http, off in a location',
			$cache . server("location / {\nproxy_cache off;\n}\n"), $unknown],
		['proxy_cache in http, a known zone in a location',
			$path . $cache . server("location / {\nproxy_cache K;\n}\n"), $unknown],
		['proxy_cache in http, off in one of two servers',
			$cache . server("proxy_cache off;\n") . server(''), $unknown],
		['proxy_cache in a server, off in its location',
			server($cache . "location / {\nproxy_cache off;\n}\n"), $unknown],
		['proxy_cache in a server, a known zone in its location',
			$path . server($cache . "location / {\nproxy_cache K;\n}\n"), $unknown],
		['proxy_cache in a location, off in a nested one',
			server("location / {\n${cache}location /a {\nproxy_cache off;\n}\n}\n"), $unknown];
}

$t->plan(3 + @cases);

for (@cases) {
	my ($name, $text, $expected) = @$_;
	my ($said, $end) = said($t, $text);
	$expected .= " in $f:$end" if $expected =~ /is unknown$|^\Q$mixed\E$/;
	is($said, $expected, $name);
}

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    secure_link $arg_h;
    secure_link_md5 $uri;
    secure_link_secret s;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "link=$secure_link;";
        }

        location /p/ {
            secure_link_secret t;
            return 200 "link=$secure_link;";
        }
    }
}

EOC

unlink "$d/nginx.pid";
$t->run();

(my $hash = md5_base64('/a')) =~ tr{+/}{-_};
like(http_get("/a?h=$hash"), qr/link=1;/, 'secure_link from http is used');
like(http_get('/q/' . md5_hex('as') . '/a'), qr/link=;/, 'secure_link_secret from http is not used');
like(http_get('/p/' . md5_hex('at') . '/a'), qr/link=a;/, 'secure_link_secret in a location');

sub server {
	my ($text) = @_;
	return "server {\nlisten 127.0.0.1:8080;\n$text}\n";
}

sub said {
	my ($t, $text) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\nevents { }\nhttp {\n"
		. "%%TEST_GLOBALS_HTTP%%\n$text\n}\n\n");
	my @lines = split /\n/, $t->read_file('test.conf');
	my ($end) = grep { $lines[$_ - 1] eq '}' } reverse 1 .. @lines;

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return ($1, $end) if $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m;
	return ($err =~ /(test is successful)/ ? $1 : $err, $end);
}
