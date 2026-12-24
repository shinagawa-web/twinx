#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http dav rewrite/)->plan(38);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set $user alice;

        location /up/ {
            alias %%TESTDIR%%/data/$user/;
            dav_methods COPY MOVE;
        }

        location /uploads/ {
            alias %%TESTDIR%%/d/;

            location ~ (\.txt|/)$ {
                dav_methods COPY MOVE;
            }
        }
    }
}

EOF

my $d = $t->testdir();

mkdir "$d/$_" for qw{ data data/alice data/bob d etc };

for my $own ('data/alice', 'd') {
	mkdir "$d/$own/c";
	$t->write_file("$own/$_", 'own') for qw{ f.txt c/f.txt };
}

for my $other ('data/bob', 'etc') {
	mkdir "$d/$other/c";
	$t->write_file("$other/$_", 'other') for qw{ f.txt c/f.txt };
}

$t->run();

for (['/up/', '/aaa../bob/', 'data/alice', 'data/bob'],
	['/uploads/', '/uploaaaa../etc/', 'd', 'etc'])
{
	my ($uri, $outside, $own, $other) = @$_;

	for my $method (qw/ COPY MOVE /) {
		for my $name (qw{ f.txt c/ }) {
			my $file = $name eq 'c/' ? 'c/f.txt' : $name;

			like(dav($method, $uri . $name, $outside . $name), qr/ 400 /,
				"$method $uri$name outside");
			is(content($t, "$own/$file"), 'own', 'source kept');
			is(content($t, "$other/$file"), 'other', 'destination kept');
		}
	}

	like(dav('COPY', "${uri}f.txt", "${uri}g.txt"), qr/ 204 /,
		"COPY $uri within");
	like(dav('MOVE', "${uri}g.txt", "${uri}h.txt"), qr/ 204 /,
		"MOVE $uri within");
	is(content($t, "$own/h.txt"), 'own', 'moved');
	like(dav('MOVE', "${uri}c/", "${uri}e/"), qr/ 201 /,
		"MOVE $uri collection within");
	is(content($t, "$own/e/f.txt"), 'own', 'collection moved');
	like(dav('COPY', "${uri}f.txt", "${uri}\xc3\xa9.txt"), qr/ 204 /,
		"COPY $uri multibyte name");
}

$t->stop();

my $n = () = $t->read_file('error.log')
	=~ /"Destination" URI "[^"]+" must be within location prefix/g;
is($n, 8, 'logged');

is(content($t, 'etc/h.txt'), undef, 'nothing outside');

sub dav {
	my ($method, $uri, $destination) = @_;
	return http(<<EOF);
$method $uri HTTP/1.1
Host: localhost
Destination: $destination
Connection: close

EOF
}

sub content {
	my ($t, $name) = @_;
	return -e $t->testdir() . "/$name" ? $t->read_file($name) : undef;
}
