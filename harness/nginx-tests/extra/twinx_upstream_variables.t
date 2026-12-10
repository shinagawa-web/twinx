#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Select;
use IO::Socket::INET;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi memcached cache rewrite/);

my $vars = 'a=$upstream_addr s=$upstream_status c=$upstream_connect_time'
	. ' h=$upstream_header_time r=$upstream_response_time l=$upstream_response_length'
	. ' i=$upstream_bytes_received o=$upstream_bytes_sent k=$upstream_cache_status';

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format vars '\$request_uri|$vars';
    access_log %%TESTDIR%%/vars.log vars;
    add_header X-Vars "$vars" always;

    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;
    fastcgi_cache_key \$request_uri;
    fastcgi_param URI \$uri;
    fastcgi_pass_request_headers off;

    upstream fnext {
        server 127.0.0.1:8083;
        server 127.0.0.1:8081 backup;
    }

    upstream mnext {
        server 127.0.0.1:8083;
        server 127.0.0.1:8082 backup;
    }

    upstream refused {
        server 127.0.0.1:8084;
        server 127.0.0.1:8081 backup;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set \$memcached_key \$request_uri;

        location /f/ { fastcgi_pass 127.0.0.1:8081; }
        location /f/plain { fastcgi_pass 127.0.0.1:8081; fastcgi_buffering off; }
        location /f/dead { fastcgi_pass 127.0.0.1:8083; }
        location /f/next { fastcgi_pass fnext; }
        location /f/refused { fastcgi_pass refused; }
        location /f/late { fastcgi_pass 127.0.0.1:8081; fastcgi_read_timeout 1s; }
        location /f/cache {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache one;
            fastcgi_cache_valid 1m;
        }

        location /f/page { fastcgi_pass 127.0.0.1:8083; error_page 502 = \@fastcgi; }
        location /f/file { fastcgi_pass 127.0.0.1:8083; error_page 502 = /static; }
        location /f/twice { fastcgi_pass 127.0.0.1:8081; fastcgi_intercept_errors on; error_page 404 = \@memcached; }
        location /p/page { proxy_pass http://127.0.0.1:8083; error_page 502 = \@fastcgi; }
        location /m/page { memcached_pass 127.0.0.1:8082; error_page 404 = \@fastcgi; }

        location /m/ { memcached_pass 127.0.0.1:8082; }
        location /m/dead { memcached_pass 127.0.0.1:8083; }
        location /m/next { memcached_pass mnext; }

        location \@fastcgi { fastcgi_pass 127.0.0.1:8081; }
        location \@memcached { memcached_pass 127.0.0.1:8082; }
        location /static { return 200 "static\\n"; }
        location /again { fastcgi_pass 127.0.0.1:8081; }
    }
}

END

$t->run_daemon(\&daemon, port(8081), 'fastcgi');
$t->run_daemon(\&daemon, port(8082), 'memcached');
$t->run_daemon(\&daemon, port(8083), 'dead');

my ($f, $m, $d, $n) = ('F', 'M', 'D', 'N');
my $fh = length(fastcgi_head(0));
my ($fl, $fi) = (4 + 16, 8 + $fh + 4 + 16);
my $f404 = $fi + length("Status: 404\x0d\x0a");
my $miss = length("END\x0d\x0a");

my @rows = (
	[ 'fastcgi', 'GET', '/f/ok', "a=F s=200 c=T h=T r=- l=0 i=$fi o=0 k=",
		"a=F s=200 c=T h=T r=T l=$fl i=$fi o=G k=-" ],
	[ 'fastcgi, unbuffered', 'GET', '/f/plain', "a=F s=200 c=T h=T r=- l=0 i=$fi o=0 k=",
		"a=F s=200 c=T h=T r=T l=$fl i=$fi o=G k=-" ],
	[ 'fastcgi, HEAD', 'HEAD', '/f/head', "a=F s=200 c=T h=T r=- l=0 i=$fi o=0 k=",
		"a=F s=200 c=T h=T r=T l=0 i=$fi o=G k=-" ],
	[ 'fastcgi, 404', 'GET', '/f/404', "a=F s=404 c=T h=T r=- l=0 i=$f404 o=0 k=",
		"a=F s=404 c=T h=T r=T l=$fl i=$f404 o=G k=-" ],
	[ 'fastcgi, closed', 'GET', '/f/dead', 'a=D s=502 c=T h=- r=T l=0 i=0 o=S k=',
		'a=D s=502 c=T h=- r=T l=0 i=0 o=S k=-' ],
	[ 'fastcgi, timeout', 'GET', '/f/late', 'a=F s=504 c=T h=- r=T l=0 i=0 o=S k=',
		'a=F s=504 c=T h=- r=T l=0 i=0 o=S k=-' ],
	[ 'fastcgi, next', 'GET', '/f/next',
		"a=D, F s=502, 200 c=T, T h=-, T r=T, - l=0, 0 i=0, $fi o=S, 0 k=",
		"a=D, F s=502, 200 c=T, T h=-, T r=T, T l=0, $fl i=0, $fi o=S, G k=-" ],
	[ 'fastcgi, refused', 'GET', '/f/refused',
		"a=N, F s=502, 200 c=-, T h=-, T r=T, - l=0, 0 i=0, $fi o=0, 0 k=",
		"a=N, F s=502, 200 c=-, T h=-, T r=T, T l=0, $fl i=0, $fi o=0, G k=-" ],
	[ 'fastcgi, cache miss', 'GET', '/f/cache', "a=F s=200 c=T h=T r=- l=0 i=$fi o=0 k=MISS",
		"a=F s=200 c=T h=T r=T l=$fl i=$fi o=G k=MISS" ],
	[ 'fastcgi, cache hit', 'GET', '/f/cache', 'a= s= c= h= r= l= i= o= k=HIT',
		'a=- s=- c=- h=- r=- l=- i=- o=- k=HIT' ],
	[ 'fastcgi, error page from fastcgi', 'GET', '/f/page',
		"a=D : F s=502 : 200 c=T : T h=- : T r=T : - l=0 : 0 i=0 : $fi o=S : 0 k=",
		"a=D : F s=502 : 200 c=T : T h=- : T r=T : T l=0 : $fl i=0 : $fi o=S : G k=-" ],
	[ 'fastcgi, static error page', 'GET', '/f/file', 'a=D s=502 c=T h=- r=T l=0 i=0 o=S k=',
		'a=D s=502 c=T h=- r=T l=0 i=0 o=S k=-' ],
	[ 'proxy, error page from fastcgi', 'GET', '/p/page',
		"a=D : F s=502 : 200 c=T : T h=- : T r=T : - l=0 : 0 i=0 : $fi o=S : 0 k=",
		"a=D : F s=502 : 200 c=T : T h=- : T r=T : T l=0 : $fl i=0 : $fi o=S : G k=-" ],
	[ 'memcached', 'GET', '/m/ok', undef, undef, 200 ],
	[ 'memcached, HEAD', 'HEAD', '/m/head', undef, undef, 200 ],
	[ 'memcached, miss', 'GET', '/m/miss', undef, undef, 404 ],
	[ 'memcached, closed', 'GET', '/m/dead', 'a=D s=502 c=T h=- r=T l=0 i=0 o=S k=',
		'a=D s=502 c=T h=- r=T l=0 i=0 o=S k=-' ],
	[ 'memcached, next', 'GET', '/m/next', undef, undef, 200 ],
);

for (@rows) {
	my ($name, $method, $uri, $head, $log, $status) = @$_;
	next if defined $head;
	my $sent = length("get $uri\x0d\x0a");
	my $value = length("VALUE $uri 0 4\x0d\x0a");
	my ($l, $i) = $status == 404 ? (0, $miss) : (4 + 7, $value + 4 + 7);
	$l = 0 if $method eq 'HEAD';
	($head, $log) = ("a=M s=$status c=T h=T r=- l=0 i=$i o=0 k=",
		"a=M s=$status c=T h=T r=T l=$l i=$i o=$sent k=-");
	($head, $log) = ("a=D, M s=502, 200 c=T, T h=-, T r=T, - l=0, 0 i=0, $i o=$sent, 0 k=",
		"a=D, M s=502, 200 c=T, T h=-, T r=T, T l=0, $l i=0, $i o=$sent, $sent k=-")
		if $name =~ /next/;
	$head = "a=M s=404 c=T h=T r=T l=0 i=$i o=$sent k=" if $status == 404;
	@$_[3, 4] = ($head, $log);
}

my $accel = $fi + length("X-Accel-Redirect: /static\x0d\x0a");
push @rows,
	[ 'fastcgi, accel redirect', 'GET', '/f/accel', undef, qr/^a=F s=200 c=T h=T r=T l=\d+ i=$accel o=\d+ k=-$/ ],
	[ 'fastcgi, accel redirect to fastcgi', 'GET', '/f/again', undef,
		qr/^a=F : F s=200 : 200 c=T : T h=T : T r=T : T l=\d+ : $fl i=\d+ : $fi o=\d+ : \d+ k=-$/ ],
	[ 'fastcgi, 404 page from memcached', 'GET', '/f/twice404', undef,
		qr/^a=F : M s=404 : 200 c=T : T h=T : T r=T : T l=0 : 11 i=$f404 : \d+ o=\d+ : \d+ k=-$/ ],
	[ 'memcached, 404 page from fastcgi', 'GET', '/m/pagemiss', undef,
		qr/^a=M : F s=404 : 200 c=T : T h=[T-] : T r=T : T l=0 : $fl i=$miss : $fi o=\d+ : \d+ k=-$/ ];

$t->plan(2 * grep({ defined $_->[3] } @rows) + grep({ !defined $_->[3] } @rows) + 1)->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081 .. 8083;

my @got = map { http("$_->[1] $_->[2] HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a") } @rows;

my $s = http("GET /f/lateabort HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a", start => 1);
select undef, undef, undef, 0.3;
close $s;
select undef, undef, undef, 0.3;

$t->stop();

my %name = (port(8081) => $f, port(8082) => $m, port(8083) => $d, port(8084) => $n);
my @log = split /\n/, $t->read_file('vars.log');

for my $n (0 .. $#rows) {
	my ($name, undef, $uri, $head, $log) = @{$rows[$n]};
	my ($count) = $got[$n] =~ /X-Got: 0*(\d+)/;
	my ($vars) = $got[$n] =~ /X-Vars: ([^\x0d]*)/;
	my (undef, $line) = split /\|/, $log[$n];

	if (!defined $head) {
		like(plain($line, \%name), $log, "$name, log " . plain($line, \%name));
		next;
	}

	$_ = plain($_, \%name) for $vars, $line;
	my $sent = sub {
		my ($text, $want) = @_;
		$text =~ s/ o=\d+([ ,])/ o=S$1/ if $want =~ / o=S/;
		$text =~ s/([ =])$count k=/$1G k=/ if $count && $want =~ /G k=/;
		return $text;
	};
	is($sent->($vars, $head), $head, "$name, header");
	is($sent->($line, $log), $log, "$name, log");
}

like(plain((split /\|/, $log[-1])[1], \%name), qr/^a=F s=- c=T h=- r=T l=0 i=0 o=\d+ k=-$/,
	'fastcgi, client gone, log');

sub plain {
	my ($text, $name) = @_;
	$text = '' unless defined $text;
	$text =~ s/127\.0\.0\.1:(\d+)/$name->{$1}/g;
	$text =~ s/\d+\.\d{3}/T/g;
	return $text;
}

sub fastcgi_head {
	return sprintf("X-Got: %05d\x0d\x0a\x0d\x0a", shift);
}

sub daemon {
	my ($port, $kind) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $pid = fork();
		die "Unable to fork(): $!\n" unless defined $pid;

		if ($pid == 0) {
			close $server;
			answer($client, $kind);
			exit 0;
		}

		close $client;
	}
}

sub answer {
	my ($c, $kind) = @_;
	my $got = '';

	if ($kind eq 'dead') {
		sysread($c, $got, 65536);
		return;
	}

	if ($kind eq 'memcached') {
		while (sysread($c, $got, 65536)) {
			my ($key) = $got =~ /^get (\S+)/ or return;
			$c->syswrite($key =~ /miss/ ? "END\x0d\x0a" : "VALUE $key 0 4\x0d\x0aSEE\x0a\x0d\x0aEND\x0d\x0a");
		}
		return;
	}

	my ($at, $uri) = (0);

	while (1) {
		while (length($got) - $at < 8) {
			sysread($c, $got, 65536, length $got) or return;
		}
		my (undef, $type, undef, $len, $pad) = unpack('CCnnC', substr($got, $at, 8));
		while (length($got) - $at < 8 + $len + $pad) {
			sysread($c, $got, 65536, length $got) or return;
		}
		$uri = $1 if $type == 4 && substr($got, $at + 8, $len) =~ m!URI(/[\w/]+)!;
		$at += 8 + $len + $pad;
		last if $type == 5 && $len == 0;
	}

	if ($uri =~ /late/) {
		IO::Select->new($c)->can_read(3);
		return;
	}

	my $out = ($uri =~ /404/ ? "Status: 404\x0d\x0a" : '')
		. ($uri =~ /accel/ ? "X-Accel-Redirect: /static\x0d\x0a" : '')
		. ($uri =~ m!^/f/again! ? "X-Accel-Redirect: /again\x0d\x0a" : '')
		. fastcgi_head($at) . "SEE\x0a";
	$c->syswrite(pack('CCnnCC', 1, 6, 1, length $out, 0, 0) . $out
		. pack('CCnnCCNN', 1, 3, 1, 8, 0, 0, 0, 0));
}
