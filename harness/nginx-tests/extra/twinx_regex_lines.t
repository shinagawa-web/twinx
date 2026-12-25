#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @lines = (
	['(?m)\\.php$', ["a.php\nb", "a.php\n", 'a.php'],
		["a.phpb\nb", "a.phpb\n", 'a.phpb']],
	['(?m:a$)', ["a\nb", "a\n", 'a'], ["ab\nb", "ab\n", 'ab']],
	['(?m)^b', ["a\nb", "a\nb\n"], ["a\nab", "ab\n", 'ab']],
);

my ($maps, $servers) = ('', '');

for my $i (0 .. $#lines) {
	my $re = $lines[$i][0];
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
        return 200 "location:no if:\$if map:\$map$i";
    }
    location ~ "$re" {
        return 200 "location:yes if:\$if map:\$map$i";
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
$count += @{$_->[1]} + @{$_->[2]} for @lines;

$t->run()->plan($count);

for my $i (0 .. $#lines) {
	my ($re, $in, $out) = @{$lines[$i]};

	check($i, $re, $_, 'yes') for @$in;
	check($i, $re, $_, 'no') for @$out;
}

sub check {
	my ($i, $re, $text, $found) = @_;

	(my $uri = $text) =~ s/(\W)/sprintf '%%%02X', ord $1/ge;
	(my $name = "$re, /$uri") =~ s/%/ /g;

	like(http_get("/$uri", PeerAddr => '127.0.0.1:' . port(8080 + $i)),
		qr/location:$found if:$found map:$found$/, $name);
}
