#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @names = qw/gzip_types ssi_types charset_types sub_filter_types
	addition_types/;
my $fits = 'text/' . 'a' x 41;
my $long = 'text/' . 'a' x 42;
my $error = 'could not build test_types_hash, you should increase '
	. 'test_types_hash_bucket_size: 64';

my $t = Test::Nginx->new()->has(qw/http gzip ssi charset sub addition/)
	->plan(5 * @names);

$t->write_file('error.log', '');

for my $n (@names) {
	is(refused($t, "server { $n $fits; }"), '', "$n - 46 characters");
	is(refused($t, "server { location / { $n $long; } }"), $error,
		"$n - 47 characters");
	is(refused($t, "$n $long; server { $n a/b; } server { }"), $error,
		"$n - inherited");
	is(refused($t, "$n $long; server { $n a/b; }"), '',
		"$n - not inherited");
	is(refused($t, "server { $n $long *; }"), '', "$n - any type");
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
	return $out =~ /(could not build .*)/ ? $1 : $out;
}
