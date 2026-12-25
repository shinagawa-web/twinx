#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'can leave orphaned process group')
	unless $ENV{TEST_NGINX_UNSAFE};

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(15);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 one;
    }
}

EOF

$t->run();

my $d = $t->testdir();
my $conf = $t->read_file('nginx.conf');
my $pid = $t->read_file('nginx.pid');

configure($t, $conf, 'new.pid', 'two');
is(command($t, '-t'), 0, 'test of the new configuration');
is(-s "$d/new.pid", 0, 'empty file after the test');

kill 'HUP', $pid;
ok(answered('two'), 'reload with another pid');
is(content("$d/new.pid"), $pid, 'new pid file');
ok(!-e "$d/nginx.pid", 'old pid file deleted');

configure($t, $conf, 'new.pid', 'three');
is(command($t, '-s', 'reload'), 0, 'signal after the reload');
ok(answered('three'), 'reload by the signal');

configure($t, $conf, 'missing/new.pid', 'four');
kill 'HUP', $pid;
ok(waited(sub { content("$d/error.log")
	=~ m!\[emerg\] .*open\(\) "\Q$d\E/missing/new\.pid" failed \(2: ! }),
	'pid file that cannot be written');
like(http_get('/'), qr/three$/, 'old configuration goes on');
is(content("$d/new.pid"), $pid, 'its pid file is kept');

configure($t, $conf, 'new.pid', 'three');
kill 'USR2', $pid;
ok(waited(sub { -s "$d/new.pid" && -e "$d/new.pid.oldbin" }), 'upgrade');
isnt(content("$d/new.pid"), $pid, 'pid of the new binary');

kill 'QUIT', $pid;
ok(waited(sub { !-e "$d/new.pid.oldbin" }), 'end of the old binary');

configure($t, $conf, 'nginx.pid', 'five');
kill 'HUP', content("$d/new.pid");
ok(waited(sub { -s "$d/nginx.pid" && !-e "$d/new.pid" }), 'pid changed back');

$t->stop();
ok(waited(sub { !-e "$d/nginx.pid" }), 'pid file deleted at the end');

sub configure {
	my ($t, $conf, $pid, $text) = @_;
	$conf =~ s!/nginx\.pid;!/$pid;!;
	$conf =~ s/return 200 one/return 200 $text/;
	$t->write_file('nginx.conf', $conf);
}

sub command {
	my ($t, @args) = @_;
	return system($Test::Nginx::NGINX, '-p', $t->testdir() . '/',
		'-c', 'nginx.conf', '-e', 'error.log', @args);
}

sub answered {
	my ($text) = @_;
	return waited(sub { (http_get('/') || '') =~ /\Q$text\E$/ });
}

sub waited {
	my ($done) = @_;
	for (1 .. 100) {
		return 1 if $done->();
		select undef, undef, undef, 0.1;
	}
	return 0;
}

sub content {
	my ($name) = @_;
	open my $fh, '<', $name or return '';
	local $/;
	return scalar <$fh>;
}
