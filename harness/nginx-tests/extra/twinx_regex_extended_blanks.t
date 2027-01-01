#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @patterns = (
	['(?x)^ / \Qc d\E $', ['c d'], ['cd', 'c  d']],
	['(?x)^/ [\Qc d\E]+ z$', ['c dz', ' z'], ['ez']],
	['(?xx)^/[e f]z$', ['ez', 'fz'], [' z']],
	['(?xx)^/[ ^ e f]z$', ['az', ' z'], ['ez', 'fz']],
	['(?xx)^/[a - c]z$', ['bz'], ['-z', ' z']],
	['(?xx)^/[a - ]z$', ['az', '-z'], [' z', 'bz']],
	['(?xx)^/[ ]a]z$', [']z', 'az'], [' z']],
	['(?xx)^/[e\ f]z$', ['ez', ' z'], ['az']],
	['(?xx)^/[e\Q f\E]z$', ['ez', ' z'], ['az']],
	['(?xx)(?x)^/[e f]z$', ['ez', ' z'], ['az']],
	['(?xx)(?-x)^/[e f]z$', ['ez', ' z'], ['az']],
);

my ($maps, $servers) = ('', '');

for my $i (0 .. $#patterns) {
	my $re = $patterns[$i][0];
	my $port = 8080 + $i;

	$maps .= "map \$http_x_text \$map$i { default no; \"~$re\" yes; }\n";
	$servers .= <<"END";
server {
    listen       127.0.0.1:$port;
    server_name  localhost;

    location = /if {
        set \$if no;
        if (\$http_x_text ~ "$re") {
            set \$if yes;
        }
        return 200 "if:\$if map:\$map$i";
    }
    location / {
        return 200 "location:no";
    }
    location ~ "$re" {
        return 200 "location:yes";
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

$t->run()->plan(2 * $count);

for my $i (0 .. $#patterns) {
	my ($re, $in, $out) = @{$patterns[$i]};

	check($i, $re, $_, 'yes') for @$in;
	check($i, $re, $_, 'no') for @$out;
}

sub check {
	my ($i, $re, $text, $found) = @_;

	(my $uri = $text) =~ s/(\W)/sprintf '%%%02X', ord $1/ge;
	my $port = port(8080 + $i);

	like(get($port, "/if", $text), qr/if:$found map:$found$/,
		"if and map, $re, $text");
	like(get($port, "/$uri", $text), qr/location:$found$/,
		"location, $re, $text");
}

sub get {
	my ($port, $uri, $text) = @_;

	return http(<<"END", PeerAddr => "127.0.0.1:$port");
GET $uri HTTP/1.0
Host: localhost
X-Text: /$text

END
}
