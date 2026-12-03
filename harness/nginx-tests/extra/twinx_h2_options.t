#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: HTTP/2 options that
# nginx 1.30.6 still accepts but that change nothing a client sees, or only
# what nginx refuses. Five are obsolete: nginx writes a warning to the error
# log at start and ignores them, whatever their value (http2_idle_timeout,
# http2_recv_timeout, http2_push, http2_push_preload,
# http2_max_concurrent_pushes; server push is gone). Three still work inside
# nginx (http2_pool_size, http2_streams_index_size, http2_recv_buffer_size)
# without a change in any answer, and nginx refuses values out of range.
# Each row of the table below is one option: a server of its own that sets
# it, and HTTP/2 requests to it. The same file runs on nginx and on twinx, and
# each response must be what nginx gives (status, the headers compared, body,
# no PUSH_PROMISE).
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

use POSIX qw/ WNOHANG /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 rewrite/);

my %files = (
	'small.html' => 'small',
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 3000),
);

# each row: the option, the server's own directives and the server's port;
# http2_recv_buffer_size is set only in http, so it is in http for all of
# the file, and its row is the server without options of its own

my @rows = (
	'http2_recv_buffer_size', '', 8080,
	'http2_idle_timeout', 'http2_idle_timeout 1s;', 8081,
	'http2_recv_timeout', 'http2_recv_timeout 1s;', 8082,
	'http2_push', 'http2_push /small.html; location /push/ { http2_push /large.html; }', 8083,
	'http2_push_preload',
		'http2_push_preload on; add_header Link "</small.html>; rel=preload";', 8084,
	'http2_max_concurrent_pushes',
		'http2_max_concurrent_pushes 1; http2_push /small.html; http2_push /large.html;', 8085,
	'http2_pool_size', 'http2_pool_size 512;', 8086,
	'http2_streams_index_size', 'http2_streams_index_size 2;', 8087,
);

my ($servers, @cases, %port) = ('');
while (my ($name, $conf, $port) = splice @rows, 0, 3) {
	$port{$name} = $port;
	$servers .= "    server { listen 127.0.0.1:$port; http2 on; root %%TESTDIR%%;"
		. " location /hdr { return 200 \$http_x_big; } $conf }\n";
	push @cases, [ $name, $port ];
}

# the obsolete options, each with the warning nginx writes at start

my %obsolete = (
	'http2_idle_timeout' => 'obsolete, use the "keepalive_timeout" directive instead',
	'http2_recv_timeout' => 'obsolete, use the "client_header_timeout" directive instead',
	'http2_push' => 'obsolete, ignored',
	'http2_push_preload' => 'obsolete, ignored',
	'http2_max_concurrent_pushes' => 'obsolete, ignored',
);

# what nginx refuses, and the obsolete options it accepts with any value:
# a name, the option and whether it goes in http rather than in the server

my @starts = (
	'http2_pool_size below the smallest pool', 'http2_pool_size 64;', 0, 'refused',
	'http2_pool_size not a multiple of 16', 'http2_pool_size 1000;', 0, 'refused',
	'http2_streams_index_size not a power of two', 'http2_streams_index_size 3;', 0, 'refused',
	'http2_recv_buffer_size too small', 'http2_recv_buffer_size 16;', 1, 'refused',
	'http2_recv_buffer_size not a size', 'http2_recv_buffer_size x;', 1, 'refused',
	'http2_idle_timeout not a time', 'http2_idle_timeout x;', 0, 'accepted',
	'http2_recv_timeout not a time', 'http2_recv_timeout x;', 0, 'accepted',
	'http2_push_preload not on or off', 'http2_push_preload yes;', 0, 'accepted',
	'http2_max_concurrent_pushes not a number', 'http2_max_concurrent_pushes x;', 0, 'accepted',
);

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    http2_recv_buffer_size 64;

$servers}

END

$t->write_file($_, $files{$_}) for keys %files;
mkdir $t->testdir() . '/push';
$t->write_file("push/$_", $files{$_}) for keys %files;

# per row and file: status, Content-Type, Content-Length, body, no push;
# then the idle connections, the streams, the large header, the warnings
# and the starts
$t->plan(5 * 2 * @cases + 2 + 1 + 2 + keys(%obsolete) + @starts / 4);

$t->run();

###############################################################################

for my $case (@cases) {
	my ($name, $port) = @$case;
	my $prefix = $name eq 'http2_push' ? '/push' : '';
	for my $file (sort keys %files) {
		my $uri = "$prefix/$file";
		my $s = Test::Nginx::HTTP2->new(port($port));
		my $sid = $s->new_stream({ path => $uri });
		my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
		my ($h) = grep { $_->{type} eq 'HEADERS' } @$frames;
		my $headers = $h ? $h->{headers} : {};
		my $body = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
		my $what = "$name, $uri";
		is($headers->{':status'}, 200, "$what, status");
		is($headers->{'content-type'}, 'text/html', "$what, Content-Type");
		is($headers->{'content-length'}, length $files{$file}, "$what, Content-Length");
		is($body, $files{$file}, "$what, body");
		is(scalar(grep { $_->{type} eq 'PUSH_PROMISE' } @$frames), 0, "$what, no push");
	}
}

# a connection idle for longer than the obsolete timeouts stays open:
# keepalive_timeout and client_header_timeout are what nginx uses

for my $name ('http2_idle_timeout', 'http2_recv_timeout') {
	my $s = Test::Nginx::HTTP2->new(port($port{$name}));
	my $sid = $s->new_stream({ path => '/small.html' });
	$s->read(all => [{ sid => $sid, fin => 1 }]);
	my $idle = $s->read(wait => 1.5);
	$sid = $s->new_stream({ path => '/small.html' });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my $body = join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' && $_->{sid} == $sid } @$frames;
	is(join(' ', (map { $_->{type} } @$idle), $body), 'small',
		"$name, open after 1.5s idle");
}

# more streams at once than http2_streams_index_size

{
	my $s = Test::Nginx::HTTP2->new(port($port{'http2_streams_index_size'}));
	my @sids = map { $s->new_stream({ path => '/small.html' }) } 1 .. 9;
	my $frames = $s->read(all => [ map { { sid => $_, fin => 1 } } @sids ]);
	my %body;
	$body{$_->{sid}} .= $_->{data} for grep { $_->{type} eq 'DATA' } @$frames;
	is(join(' ', map { $body{$_} // '' } @sids), join(' ', ('small') x 9),
		'http2_streams_index_size, 9 streams');
}

# a header and a body far larger than http2_recv_buffer_size

{
	my $big = 'x' x 3000;
	my $s = Test::Nginx::HTTP2->new(port(8080));
	my $sid = $s->new_stream({ path => '/hdr', headers => [
		{ name => ':method', value => 'GET' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => '/hdr' },
		{ name => ':authority', value => 'localhost' },
		{ name => 'x-big', value => $big, mode => 2 },
	]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my $body = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
	is($body, $big, 'http2_recv_buffer_size, large header');

	$sid = $s->new_stream({ path => '/small.html', method => 'POST',
		body => 'y' x 5000 });
	$frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($h) = grep { $_->{type} eq 'HEADERS' } @$frames;
	is($h && $h->{headers}{':status'}, 405, 'http2_recv_buffer_size, large body');
}

$t->stop();

# the warnings at start

my $log = $t->read_file('error.log');
for my $name (sort keys %obsolete) {
	like($log, qr/\[warn\] .*the "\Q$name\E" directive is \Q$obsolete{$name}\E in /,
		"$name, warning");
}

# each on a port of its own, for what starts may not have closed the last yet

my $port = 8100;

while (my ($name, $conf, $http, $expect) = splice @starts, 0, 4) {
	is(start($t, $port++, 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ($http ? " $conf" : '')
		. ' server { listen 127.0.0.1:8080; http2 on; '
		. ($http ? '' : $conf) . ' } }'), $expect, $name);
}

###############################################################################

sub start {
	my ($t, $port, $conf) = @_;
	my $d = $t->testdir();

	$conf =~ s/127\.0\.0\.1:8080/127.0.0.1:$port/g;
	$t->write_file_expand('nginx.conf', "%%TEST_GLOBALS%%\ndaemon off;\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDERR, '>', '/dev/null';
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		return 'refused' if waitpid($pid, WNOHANG) != 0;
		last if -s "$d/nginx.pid";
		select undef, undef, undef, 0.01;
	}

	for (1 .. 500) {
		kill 'TERM', $pid;
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";
	return 'accepted';
}

###############################################################################
