#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @names = qw!f0100 f0000 f0644 d0311 none d0000 d0000/in!;

my $t = Test::Nginx->new()->has(qw/http rewrite/);

my $tests = 'set $r "";' . join('', map {
	"\nif (-$_ \$request_filename) { set \$r \"\${r}$_\"; }"
	. "\nif (!-$_ \$request_filename) { set \$r \"\$r!$_\"; }"
} qw/f e d x/) . "\nreturn 200 \"[\$r]\";";

my $conf = <<'END';

%%TEST_GLOBALS%%

daemon off;
user nobody nogroup;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_log %%TESTDIR%%/crit.log crit;

        location /off/ {
            alias %%TESTDIR%%/www/;
            FILE_TESTS
        }

        location /on/ {
            alias %%TESTDIR%%/www/;
            open_file_cache max=100;
            FILE_TESTS
        }

        location /errors/ {
            alias %%TESTDIR%%/www/;
            open_file_cache max=100;
            open_file_cache_errors on;
            FILE_TESTS
        }
    }
}

END

$conf =~ s/FILE_TESTS/$tests/g;
$t->write_file_expand('nginx.conf', $conf);

my $d = $t->testdir();
mkdir "$d/www" or die "mkdir: $!";
chmod 0755, $d, "$d/www";
for (qw/0100 0000 0644/) {
	$t->write_file("www/f$_", 'file');
	chmod oct($_), "$d/www/f$_" or die "chmod: $!";
}
mkdir "$d/www/$_" or die "mkdir: $!" for qw/d0311 d0000/;
$t->write_file('www/d0000/in', 'file');
chmod 0311, "$d/www/d0311" or die "chmod: $!";
chmod 0000, "$d/www/d0000" or die "chmod: $!";

plan(skip_all => 'files stay readable') if $> != 0 && -r "$d/www/f0000";

$t->run()->plan(3 * @names * 2);

my $no = '!f!e!d!x';
my %stated = (
	f0100 => 'fe!dx', f0000 => 'fe!d!x', f0644 => 'fe!d!x',
	d0311 => '!fedx', d0000 => '!fed!x',
);

for my $at (qw/off on errors/) {
	my $call = $at eq 'off' ? 'stat()' : 'open()';
	for my $name (@names) {
		my $refused = $name eq 'd0000/in'
			|| $at ne 'off' && $name !~ /f0644|none/;
		my $want = $refused ? $no : $stated{$name} || $no;
		like(http_get("/$at/$name"), qr/\[\Q$want\E\]$/, "$at $name");
		is(logged($t, "/$at/$name", "$call \"$d/www/$name\""),
			$refused ? 8 : 0, "$at $name logged");
	}
}

chmod 0700, "$d/www/d0000", "$d/www/d0311";

sub logged {
	my ($t, $uri, $what) = @_;
	return scalar grep {
		/\[crit\] .*\Q$what failed (13: Permission denied), client\E/
			&& /"GET \Q$uri\E HTTP/
	} split /\n/, $t->read_file('crit.log');
}
