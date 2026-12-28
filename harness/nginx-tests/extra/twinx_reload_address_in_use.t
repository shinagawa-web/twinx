#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::IP;
use Time::HiRes qw/ time sleep /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(6);

my $both = 'listen 127.0.0.1:8080; listen 127.0.0.1:8081;';

$t->write_file_expand('nginx.conf', conf('listen 127.0.0.1:8080;', 'one'));
$t->run();

like(http_get('/'), qr/one$/, 'before a reload');

my $holder = IO::Socket::IP->new(Proto => 'tcp', LocalHost => '127.0.0.1',
	LocalPort => port(8081), Listen => 5, ReuseAddr => 1)
	or die "Can't hold port: $!\n";

$t->write_file_expand('nginx.conf', conf($both, 'two'));
kill 'HUP', $t->read_file('nginx.pid');

my $p = port(8081);
my $log = logged($t, qr/still could not bind\(\)/);

like($log, qr/\[emerg\] .*bind\(\) to 127\.0\.0\.1:$p failed \(98: Address already in use\)/,
	'address in use logged');
like($log, qr/\[emerg\] .*still could not bind\(\)/, 'reload refused');
like(http_get('/'), qr/one$/, 'old configuration answers');

close $holder;

$t->write_file_expand('nginx.conf', conf($both, 'three'));
kill 'HUP', $t->read_file('nginx.pid');

like(answer(8080, qr/three$/), qr/three$/, 'the next good reload');
like(answer(8081, qr/three$/), qr/three$/, 'the next good reload, new address');

sub conf {
	my ($listen, $text) = @_;
	return <<"EOF";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        $listen
        server_name  localhost;

        return 200 $text;
    }
}

EOF
}

sub logged {
	my ($t, $message) = @_;
	my $until = time() + 10;
	my $log;
	do {
		$log = $t->read_file('error.log');
		return $log if $log =~ $message;
		sleep(0.05);
	} while (time() < $until);
	return $log;
}

sub answer {
	my ($port, $text) = @_;
	my $until = time() + 5;
	my $r;
	do {
		my $s = IO::Socket::IP->new(Proto => 'tcp',
			PeerAddr => '127.0.0.1:' . port($port));
		$r = $s ? http_get('/', socket => $s) : '';
		return $r if $r =~ $text;
		sleep(0.05);
	} while (time() < $until);
	return $r;
}
