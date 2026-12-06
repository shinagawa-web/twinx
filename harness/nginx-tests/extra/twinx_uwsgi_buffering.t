#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the uwsgi buffering
# directives of #738 (group B of #724, plan #736). Each row of the first table
# below is one directive, set in a location of its own, and the request sent
# to it; a uwsgi responder written here answers with a header or a body of the
# size the query asks for. The same file runs on nginx and on twinx, and each
# response must be what nginx gives: status and body length, whether the body
# was held in a temporary file (the "buffered to a temporary file" warning in
# the error log), and for uwsgi_limit_rate how long the answer takes. The
# second table is uwsgi_request_buffering: whether nginx connects to the
# responder before the client has sent the whole request body. The third table
# is what nginx refuses to start with: the sizes the buffering directives must
# keep to each other.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Socket::INET;
use POSIX qw/ WNOHANG /;
use Time::HiRes qw/ time /;

my $t = Test::Nginx->new()->has(qw/http uwsgi/);

my $big = 10000000;

# each row: the directive, what its location sets, the query (h: a header of
# that many bytes; b: a body of that many bytes and "END"), the status, whether
# the client reads only after a wait so that nginx has to hold the body (and
# then whether nginx wrote it to a temporary file), and for uwsgi_limit_rate
# whether the answer takes a second or more; the location is /<n>/ for the
# row's index n

my @rows = (
	[ 'uwsgi_buffer_size', '', 'h=10000', 502 ],
	[ 'uwsgi_buffer_size', 'uwsgi_buffer_size 1k;', 'h=2000', 502 ],
	[ 'uwsgi_buffer_size', 'uwsgi_buffer_size 12k;', 'h=10000', 200 ],
	[ 'uwsgi_buffers', 'uwsgi_buffers 4 4k;', "b=$big", 200, 1 ],
	[ 'uwsgi_buffers', 'uwsgi_buffers 4096 4k;', "b=$big", 200, 0 ],
	[ 'uwsgi_buffering', 'uwsgi_buffers 4 4k; uwsgi_buffering off;',
		"b=$big", 200, 0 ],
	[ 'uwsgi_max_temp_file_size',
		'uwsgi_buffers 4 4k; uwsgi_max_temp_file_size 0;',
		"b=$big", 200, 0 ],
	[ 'uwsgi_temp_file_write_size',
		'uwsgi_buffers 4 4k; uwsgi_temp_file_write_size 64k;',
		"b=$big", 200, 1 ],
	[ 'uwsgi_busy_buffers_size',
		'uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 8k;',
		"b=$big", 200, 1 ],
	[ 'uwsgi_limit_rate', 'uwsgi_limit_rate 40k;', 'b=100000', 200,
		undef, 1 ],
	[ 'uwsgi_limit_rate', '', 'b=100000', 200, undef, 0 ],
);

# uwsgi_request_buffering: what the location sets, and whether nginx has
# connected to the responder while the client still holds back half of the
# request body; the location is /e<n>/ for the row's index n

my @early = (
	[ '', 0 ],
	[ 'uwsgi_request_buffering off;', 1 ],
);

# what nginx refuses to start with, or starts with, in a location that passes
# to the responder

my @conf = (
	[ 'uwsgi_buffers of one buffer', 'uwsgi_buffers 1 4k;', 'refused' ],
	[ 'uwsgi_buffers of two buffers', 'uwsgi_buffers 2 4k;'
		. ' uwsgi_busy_buffers_size 4k;', 'accepted' ],
	[ 'uwsgi_buffer_size whose default busy size is too large',
		'uwsgi_buffer_size 16k;', 'refused' ],
	[ 'uwsgi_busy_buffers_size below one buffer',
		'uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 2k;', 'refused' ],
	[ 'uwsgi_busy_buffers_size of all buffers',
		'uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 16k;', 'refused' ],
	[ 'uwsgi_busy_buffers_size of all buffers but one',
		'uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 12k;', 'accepted' ],
	[ 'uwsgi_temp_file_write_size below one buffer',
		'uwsgi_buffers 4 4k; uwsgi_temp_file_write_size 2k;', 'refused' ],
	[ 'uwsgi_temp_file_write_size of one buffer',
		'uwsgi_buffers 4 4k; uwsgi_temp_file_write_size 4k;', 'accepted' ],
	[ 'uwsgi_max_temp_file_size below one buffer',
		'uwsgi_buffers 4 4k; uwsgi_max_temp_file_size 2k;', 'refused' ],
	[ 'uwsgi_max_temp_file_size of one buffer',
		'uwsgi_buffers 4 4k; uwsgi_max_temp_file_size 4k;', 'accepted' ],
	[ 'uwsgi_limit_rate not a size', 'uwsgi_limit_rate x;', 'refused' ],
	[ 'uwsgi_buffering not a flag', 'uwsgi_buffering x;', 'refused' ],
	[ 'uwsgi_request_buffering not a flag', 'uwsgi_request_buffering x;',
		'refused' ],
);

my $tests = 0;
for my $r (@rows) {
	$tests += 2;
	$tests++ if defined $r->[4];
	$tests++ if defined $r->[5];
}
$t->plan($tests + 2 * @early + @conf);

for my $c (@conf) {
	my ($name, $set, $expect) = @$c;
	is(start($t, port(8082), <<"END"), $expect, $name);
events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            uwsgi_pass 127.0.0.1:%%PORT_8081%%;
            $set
        }
    }
}
END
}

my $locations = '';
for my $n (0 .. $#rows) {
	$locations .= "        location /$n/ {\n"
		. "            uwsgi_pass 127.0.0.1:%%PORT_8081%%;\n"
		. "            uwsgi_param QUERY_STRING \$query_string;\n"
		. ($rows[$n][1] ? "            $rows[$n][1]\n" : '')
		. "        }\n";
}
for my $n (0 .. $#early) {
	$locations .= "        location /e$n/ {\n"
		. "            uwsgi_pass 127.0.0.1:%%PORT_8081%%;\n"
		. "            uwsgi_param CONTENT_LENGTH \$content_length;\n"
		. ($early[$n][0] ? "            $early[$n][0]\n" : '')
		. "        }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    error_log %%TESTDIR%%/uwsgi.log warn;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}

END

$t->write_file('connections', '');
$t->run_daemon(\&uwsgi_daemon, $t);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

for my $n (0 .. $#rows) {
	my ($name, $set, $query, $status, $held, $slow) = @{$rows[$n]};
	my $what = "$name: " . ($set || 'defaults') . ", $query";

	my $before = log_warnings();
	my $start = time();
	my $r;

	if (defined $held) {
		my $s = http_get("/$n/?$query", start => 1);
		select undef, undef, undef, 2;
		$r = http_end($s);
	} else {
		$r = http_get("/$n/?$query");
	}

	my $took = time() - $start;
	my ($size) = $query =~ /b=(\d+)/;

	like($r, qr!^HTTP/1\.1 $status !, "$what: status");

	if ($status == 200 && defined $size) {
		my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
		is(length($body // ''), $size + 3, "$what: body");
	} else {
		my $sent = $r =~ /X-Big: h+/ ? 'header' : 'no header';
		is($sent, $status == 200 ? 'header' : 'no header', "$what: header");
	}

	is(log_warnings() - $before, $held, "$what: temporary file")
		if defined $held;
	is($took >= 1 ? 1 : 0, $slow, "$what: a second or more")
		if defined $slow;
}

for my $n (0 .. $#early) {
	my ($set, $connected) = @{$early[$n]};
	my $what = 'uwsgi_request_buffering: ' . ($set || 'defaults');

	my $before = connections();

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080),
	) or die "Can't connect to nginx: $!\n";

	$s->print("POST /e$n/ HTTP/1.0" . "\x0d\x0a"
		. 'Host: localhost' . "\x0d\x0a"
		. 'Content-Length: 10' . "\x0d\x0a\x0d\x0a"
		. '12345');
	select undef, undef, undef, 1;

	is(connections() - $before, $connected,
		"$what: connected before the whole body");

	$s->print('67890');
	my $r = '';
	while (defined(my $l = $s->getline())) { $r .= $l; }

	like($r, qr!^HTTP/1\.1 200 .*\x0d\x0a\x0d\x0abody=1234567890\z!s,
		"$what: answer");
}

# the subs below hold it, so that its last checks would come too late

undef $t;

###############################################################################

# how many "buffered to a temporary file" warnings the error log has

sub log_warnings {
	my $log = $t->read_file('uwsgi.log');
	my $count = () = $log =~ /an upstream response is buffered to a temporary file/g;
	return $count;
}

# how many connections the responder has accepted

sub connections {
	return length($t->read_file('connections'));
}

# whether a server starts with a configuration: "refused" or "accepted"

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

# a uwsgi responder: it reads the 4-byte header and the variables, then the
# body of CONTENT_LENGTH bytes, and answers with a status line, the header and
# body the query asks for, or "body=" and the request body

sub uwsgi_daemon {
	my ($t) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1,
	) or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		open my $fh, '>>', $t->testdir() . '/connections';
		print $fh 'x';
		close $fh;

		my $head = read_full($client, 4);
		next unless length($head) == 4;
		my (undef, $size) = unpack('CvC', $head);
		my $vars = read_full($client, $size);

		my %env;
		while (length($vars) >= 2) {
			my $kl = unpack('v', substr($vars, 0, 2, ''));
			my $k = substr($vars, 0, $kl, '');
			my $vl = unpack('v', substr($vars, 0, 2, ''));
			$env{$k} = substr($vars, 0, $vl, '');
		}

		my $body = read_full($client, $env{CONTENT_LENGTH} || 0);
		my %q = map { split /=/, $_, 2 } split /&/, $env{QUERY_STRING} // '';

		my $r = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n";
		$r .= 'X-Big: ' . ('h' x $q{h}) . "\r\n" if $q{h};
		$r .= "\r\n";
		$r .= 'x' x $q{b} . 'END' if $q{b};
		$r .= "body=$body" if $env{CONTENT_LENGTH};

		print $client $r;
		close $client;
	}
}

sub read_full {
	my ($s, $n) = @_;
	my $buf = '';
	while (length($buf) < $n) {
		my $got = $s->sysread($buf, $n - length($buf), length($buf));
		last unless $got;
	}
	return $buf;
}

###############################################################################
