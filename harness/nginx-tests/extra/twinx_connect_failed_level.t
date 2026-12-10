#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Socket::UNIX; };
plan(skip_all => 'IO::Socket::UNIX not installed') if $@;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi grpc memcached/)
	->has(qw/rewrite stream unix/);

my $d = $t->testdir();
my $closed = '127.0.0.1:' . port(8081);
my $broadcast = '127.255.255.255:' . port(8081);

close(IO::Socket::UNIX->new(Local => "$d/left.sock", Listen => 1)
	|| die "Can't create listening socket: $!\n");

my @rows = (
	[ 'no unix socket', "unix:$d/none.sock",
		"crit connect() to unix:$d/none.sock failed (2: No such file or directory)" ],
	[ 'unix socket nobody listens on', "unix:$d/left.sock",
		"error connect() to unix:$d/left.sock failed (111: Connection refused)" ],
	[ 'closed port', $closed, 'error connect() failed (111: Connection refused)' ],
	[ 'broadcast address', $broadcast,
		"error connect() to $broadcast failed (101: Network is unreachable)" ],
);

my @modules = qw/proxy fastcgi scgi uwsgi grpc memcached/;
my ($locations, $servers) = ('', '');

for my $n (0 .. $#rows) {
	my $to = $rows[$n][1];

	$locations .= "        location = /$_/$n {\n            ${_}_pass "
		. ($_ eq 'proxy' ? 'http://' : '') . "$to;\n        }\n" for @modules;
	$servers .= "    server {\n        listen      127.0.0.1:" . port(8082 + $n) . ";\n"
		. "        proxy_pass  $to;\n"
		. "        error_log   $d/stream$n.log;\n    }\n";
}

$t->plan(@rows * (@modules + 1))->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set \$memcached_key a;

$locations    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

$servers}

END

$t->run();

for my $module (@modules) {
	for my $n (0 .. $#rows) {
		http_get("/$module/$n");
		is(failed($t->read_file('error.log'), qr/request: "GET \/$module\/$n /),
			$rows[$n][2], "$module, $rows[$n][0]");
	}
}

for my $n (0 .. $#rows) {
	stream('127.0.0.1:' . port(8082 + $n))->read();
	is(failed($t->read_file("stream$n.log"), qr/./), $rows[$n][2], "stream, $rows[$n][0]");
}

sub failed {
	my ($log, $of) = @_;
	my ($line) = grep { /connect\(\)/ && $_ =~ $of } split /\n/, $log;
	return 'nothing' unless defined $line;
	return $line =~ /\[(\w+)\] \S+ \*\d+ (connect\(\).*?) while connecting to upstream, / ? "$1 $2" : $line;
}
