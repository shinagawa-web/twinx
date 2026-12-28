#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl limit_conn rewrite/)->plan(9);

$t->write_file_expand('nginx.conf', conf('', 'one'));
$t->run();

like(http_get('/'), qr/one$/, 'before a reload');

my $s = http("GET / HTTP/1.0\r\n", start => 1);

my $arguments = qr/\[emerg\] .*invalid number of arguments in "limit_conn_zone" directive/;
my $missing = qr/\[emerg\] .*cannot load certificate "[^"]*missing\.crt": .*No such file or directory/;

my %n;
for (
	['limit_conn_zone $remote_addr;', $arguments],
	['limit_conn_zone;', $arguments],
	['ssl_certificate missing.crt; ssl_certificate_key missing.key;', $missing],
) {
	my ($bad, $message) = @$_;
	my $n = ++$n{$message};
	$t->write_file_expand('nginx.conf', conf($bad, 'two'));
	kill 'HUP', $t->read_file('nginx.pid');

	is(refused($t, $message, $n), $n, "refused: $bad");
	like(http_get('/'), qr/one$/, "answered after: $bad");
}

like(http("\r\n", socket => $s), qr/one$/, 'request open during the reloads');

$t->write_file_expand('nginx.conf', conf('', 'three'));
kill 'HUP', $t->read_file('nginx.pid');

my $r;
for (1 .. 50) {
	$r = http_get('/');
	last if $r =~ /three$/;
	select undef, undef, undef, 0.1;
}

like($r, qr/three$/, 'the next good reload');

sub conf {
	my ($extra, $text) = @_;
	return <<"EOF";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    $extra

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 $text;
    }
}

EOF
}

sub refused {
	my ($t, $message, $n) = @_;
	my $found = 0;
	for (1 .. 50) {
		my $log = $t->read_file('error.log');
		$found = () = $log =~ /$message/g;
		last if $found >= $n;
		select undef, undef, undef, 0.1;
	}
	return $found;
}
