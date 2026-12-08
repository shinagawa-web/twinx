#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(4);

my $conf = <<'END';

%%TEST_GLOBALS%%

daemon off;
lock_file %%TESTDIR%%/LOCK;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "TEXT";
        }
    }
}

END

my $conf_for = sub {
	my ($lock, $text) = @_;
	(my $c = $conf) =~ s/LOCK/$lock/;
	$c =~ s/TEXT/$text/;
	return $c;
};

my $reloaded = sub {
	my ($text) = @_;
	for (1 .. 50) {
		my $r = http_get('/') // '';
		return 1 if $r =~ /\r\n\r\n\Q$text\E$/;
		select undef, undef, undef, 0.2;
	}
	return 0;
};

my $line = qr/\[emerg\] .*"lock_file" could not be changed, ignored/;

$t->write_file_expand('nginx.conf', $conf_for->('a.lock', 'first'));
$t->run();

$t->write_file_expand('nginx.conf', $conf_for->('a.lock', 'second'));
$t->reload();
ok($reloaded->('second'), 'same lock_file, reloaded');
unlike($t->read_file('error.log'), $line, 'same lock_file, no message');

$t->write_file_expand('nginx.conf', $conf_for->('b.lock', 'third'));
$t->reload();
ok($reloaded->('third'), 'changed lock_file, reloaded');
like($t->read_file('error.log'), $line, 'changed lock_file, could not be changed');
