#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi uwsgi scgi cache rewrite/)
	->plan(17);

my $d = $t->testdir();
my $n = 0;

configure($t, 'proxy', 'a levels=1:2', '1m', 'first');
$t->run();

for my $module (qw/proxy fastcgi uwsgi scgi/) {
	reload($t, $module, 'a levels=1:2', '1m', "$module kept");
	like(answer("$module kept"), qr/$module kept$/, "$module same path");

	like(refused($t, $module, 'b levels=1:2', '1m'),
		qr!cache "Z" uses the "\Q$d\E/b" cache path while previously it used the "\Q$d\E/a" cache path$!m,
		"$module other path");
	like(refused($t, $module, 'a levels=2:1', '1m'),
		qr/cache "Z" had previously different levels$/m,
		"$module other levels");

	like(http_get('/'), qr/$module kept$/, "$module old configuration");
}

reload($t, 'scgi', 'b levels=2:1', '2m', 'other size');
like(answer('other size'), qr/other size$/, 'other size, path and levels');

sub refused {
	my ($t, $module, $path, $size) = @_;
	my $log = reload($t, $module, $path, $size, 'refused');
	my $said = '';
	for (1 .. 50) {
		$said = -e "$t->{_testdir}/$log" ? $t->read_file($log) : '';
		last if $said =~ /\[emerg\]/;
		select undef, undef, undef, 0.1;
	}
	return $said;
}

sub answer {
	my ($text) = @_;
	my $r = '';
	for (1 .. 50) {
		$r = http_get('/') || '';
		last if $r =~ /$text$/;
		select undef, undef, undef, 0.1;
	}
	return $r;
}

sub reload {
	my ($t, @conf) = @_;
	my $log = configure($t, @conf);
	kill 'HUP', $t->read_file('nginx.pid') =~ /(\d+)/;
	return $log;
}

sub configure {
	my ($t, $module, $path, $size, $text) = @_;
	my $log = 'zone' . $n++ . '.log';

	$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

error_log %%TESTDIR%%/$log emerg;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ${module}_cache_path %%TESTDIR%%/$path keys_zone=Z:$size;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 "$text";
    }
}

EOF

	return $log;
}
