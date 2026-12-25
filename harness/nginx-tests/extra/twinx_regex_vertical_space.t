#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @vertical = qw/%0A %0B %0C %0D %85/;
my @patterns = (
	['a\vb', [map { "/a${_}b" } @vertical], ['/ab', '/a%09b', '/avb']],
	['[\v]', [map { "/a$_" } @vertical], ['/a', '/a%09', '/av']],
	['^\V+$', ['/ab', '/a%09b', '/a%84b'], [map { "/a${_}b" } @vertical]],
);

my ($maps, $servers) = ('', '');

for my $i (0 .. $#patterns) {
	my $re = $patterns[$i][0];
	my $port = 8080 + $i;

	$maps .= "map \$uri \$map$i { default no; \"~$re\" yes; }\n";
	$servers .= <<"END";
server {
    listen       127.0.0.1:$port;
    server_name  localhost;

    set \$if no;
    if (\$uri ~ "$re") {
        set \$if yes;
    }

    location / {
        return 200 "if:\$if map:\$map$i location:no";
    }
    location ~ "$re" {
        return 200 "if:\$if map:\$map$i location:yes";
    }
}
END
}

my $t = Test::Nginx->new()->has(qw/http map rewrite/);

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    $maps
    $servers
}

END

my $count = 0;
$count += @{$_->[1]} + @{$_->[2]} for @patterns;

$t->run()->plan($count);

for my $i (0 .. $#patterns) {
	my ($re, $in, $out) = @{$patterns[$i]};

	check($i, $re, $_, 'yes') for @$in;
	check($i, $re, $_, 'no') for @$out;
}

sub check {
	my ($i, $re, $uri, $found) = @_;

	like(http_get($uri, PeerAddr => '127.0.0.1:' . port(8080 + $i)),
		qr/if:$found map:$found location:$found$/, "$re, $uri");
}
