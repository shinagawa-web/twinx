#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $name = join '.', 'a' x 24, 'b' x 24, 'c' x 24, 'example';
my $label = 'd' x 47 . '.example';

my $t = Test::Nginx->new()->has(qw/http map referer rewrite/)->plan(23);

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map \$arg_n \$m {
        hostnames;
        default  none;
        .$name  dotted;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "first:\$m";
        }

        location /referer {
            valid_referers .$name;
            return 200 "invalid:\$invalid_referer";
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  .$name;
        return       200 second;
    }
}

EOF

$t->run();

like(http_get("/?n=$name"), qr/first:dotted$/, 'map - bare name');
like(http_get("/?n=www.$name"), qr/first:dotted$/, 'map - name below');
like(http_get("/?n=x$name"), qr/first:none$/, 'map - other name');

like(referer($name), qr/invalid:$/, 'valid_referers - bare name');
like(referer("www.$name"), qr/invalid:$/, 'valid_referers - name below');
like(referer("x$name"), qr/invalid:1$/, 'valid_referers - other name');

like(host($name), qr/second$/, 'server_name - bare name');
like(host("www.$name"), qr/second$/, 'server_name - name below');
like(host("x$name"), qr/first:none$/, 'server_name - other name');

my %conf = (
	map_hash => sub { 'map $host $m { hostnames; '
		. join(' ', map { "$_ 1;" } @_) . ' }' },
	referer_hash => sub { "server { valid_referers @_; }" },
	server_names_hash => sub { "server { server_name @_; }"
		. ' server { server_name other; }' },
);

for my $hash (sort keys %conf) {
	my $conf = $conf{$hash};

	is(refused($t, $conf->(".$name")), '', "$hash - dotted");
	is(refused($t, $conf->("*.$name")), '', "$hash - star");
	is(refused($t, $conf->($name)), $hash, "$hash - exact");
	is(refused($t, $conf->(".$label")), $hash, "$hash - long label");
}

is(refused($t, $conf{server_names_hash}->("$label .$label")),
	'server_names_hash', 'long exact name before the dotted one');
is(refused($t, $conf{server_names_hash}->(".$name $name")), '',
	'long exact name ignored after the dotted one');

sub host {
	my ($host) = @_;
	return http("GET / HTTP/1.0\x0d\x0aHost: $host\x0d\x0a\x0d\x0a");
}

sub referer {
	my ($host) = @_;
	return http("GET /referer HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
		. "Referer: http://$host/\x0d\x0a\x0d\x0a");
}

sub refused {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('check.conf', <<"EOF");
error_log $d/check.log;
pid $d/check.pid;
events { }
http {
    access_log off;
    client_body_temp_path $d/check_body;
    proxy_temp_path $d/check_proxy;
    fastcgi_temp_path $d/check_fastcgi;
    uwsgi_temp_path $d/check_uwsgi;
    scgi_temp_path $d/check_scgi;
    $conf
}
EOF

	my $out = qx($ENV{TEST_NGINX_BINARY} -t -p $d/ -c $d/check.conf 2>&1);
	return '' if $? == 0;
	return $out =~ /could not build (\w+)/ ? $1 : $out;
}
