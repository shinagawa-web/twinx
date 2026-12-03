#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: http core directives that
# change how a connection ends or what an answer holds (#761). Each row sets
# one directive in a location of its own, beside a location that leaves it at
# its default, and the requests show the difference a client sees:
#
#   msie_padding           the padding comment in an error page for MSIE
#   recursive_error_pages  an error_page target's own error_page is followed
#   lingering_timeout      how long an unread request body is waited for
#   lingering_time         how long an unread request body is read at most
#   keepalive_min_timeout  a keep-alive connection outlives a reload
#
# The same file runs on nginx and on twinx, and each answer must be what
# nginx gives.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time sleep /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

$SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(14);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

        location /padding/ {
        }

        location /padding-off/ {
            msie_padding off;
        }

        location /recursive/ {
            recursive_error_pages on;
            error_page 404 /recursive/second;

            location = /recursive/second {
                error_page 404 = /final;
                return 404;
            }
        }

        location /not-recursive/ {
            error_page 404 /not-recursive/second;

            location = /not-recursive/second {
                error_page 404 = /final;
                return 404;
            }
        }

        location = /final {
            return 200 "final\n";
        }

        location /linger/ {
            return 200 "ok\n";
        }

        location /linger-timeout/ {
            lingering_timeout 1s;
            return 200 "ok\n";
        }

        location /linger-time/ {
            lingering_time 2s;
            return 200 "ok\n";
        }

        location /keepalive/ {
            return 200 "ok\n";
        }

        location /keepalive-min/ {
            keepalive_min_timeout 30s;
            return 200 "ok\n";
        }
    }
}

EOF

$t->run();

###############################################################################

# msie_padding: nginx pads an error page for MSIE (and Chrome) unless it is
# off

my $msie = 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)';
my $padding = qr/<!-- a padding to disable MSIE and Chrome friendly error page -->/;

my $r = get('/padding/none', "User-Agent: $msie");
like($r, qr/^HTTP\/1\.1 404 Not Found\x0d\x0a.*\x0d\x0a\x0d\x0a<html>.*$padding/s,
	'msie_padding on, padded 404');
$r = get('/padding-off/none', "User-Agent: $msie");
like($r, qr/^HTTP\/1\.1 404 Not Found\x0d\x0a.*<\/html>\x0d\x0a\z/s,
	'msie_padding off, 404 page');
unlike($r, $padding, 'msie_padding off, no padding');
unlike(get('/padding/none'), $padding, 'msie_padding on, no padding without MSIE');

# recursive_error_pages: the error_page of the location an error_page leads
# to is followed only when it is on

$r = get('/recursive/none');
like($r, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, 'recursive_error_pages on, status');
like($r, qr/\x0d\x0a\x0d\x0afinal\n\z/, 'recursive_error_pages on, body');
$r = get('/not-recursive/none');
like($r, qr/^HTTP\/1\.1 404 Not Found\x0d\x0a/, 'recursive_error_pages off, status');
like($r, qr/<title>404 Not Found<\/title>/, 'recursive_error_pages off, body');

# lingering_timeout and lingering_time: each POST says it has a long body but
# sends only some of it, and is answered at once; nginx then reads the rest
# for lingering_timeout without data, or for lingering_time at most even while
# data comes. Two connections stay silent and two send a byte every 0.25s.

my %linger = (
	timeout => post('/linger-timeout/'),
	silent => post('/linger/'),
	time => post('/linger-time/'),
	trickle => post('/linger/'),
);

my %closed;
my $start = time();
while (time() - $start < 4.5) {
	for my $name (keys %linger) {
		next if $closed{$name};
		my $s = $linger{$name};
		$s->syswrite('x') if $name eq 'time' || $name eq 'trickle';
		if (IO::Select->new($s)->can_read(0)) {
			my $n = $s->sysread(my $buf, 4096);
			$closed{$name} = time() - $start unless $n;
		}
	}
	if (!$closed{silent} && time() - $start >= 3) {
		$closed{silent_at_3s} = 0;
	}
	sleep 0.25;
}

ok($closed{timeout} && $closed{timeout} < 3, 'lingering_timeout 1s, closed');
ok(exists $closed{silent_at_3s}, 'lingering_timeout default, open after 3s');
ok($closed{time} && $closed{time} < 4.5, 'lingering_time 2s, closed while data comes');
ok(!$closed{trickle}, 'lingering_time default, open while data comes');

# keepalive_min_timeout: on reload, the old worker closes an idle keep-alive
# connection, but not one still within keepalive_min_timeout, which then gets
# an answer

my $idle = keepalive('/keepalive/');
my $min = keepalive('/keepalive-min/');

$t->reload();

my $gone = 0;
if (IO::Select->new($idle)->can_read(5)) {
	$gone = !$idle->sysread(my $buf, 4096);
}
ok($gone, 'keepalive_min_timeout default, closed on reload');

$min->syswrite("GET /keepalive-min/ HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a");
like(answer($min), qr/^HTTP\/1\.1 200 OK\x0d\x0a.*\x0d\x0a\x0d\x0aok\n\z/s,
	'keepalive_min_timeout 30s, answered after reload');

###############################################################################

sub get {
	my ($uri, @headers) = @_;
	return http(join("\x0d\x0a", "GET $uri HTTP/1.0", 'Host: localhost',
		@headers, '', ''));
}

sub connect_to {
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080))
		or die "Can't connect to nginx: $!\n";
	return $s;
}

# reads one answer with a Content-Length body, for up to 5 seconds

sub answer {
	my ($s) = @_;
	my ($r, $sel) = ('', IO::Select->new($s));
	my $end = time() + 5;
	while (time() < $end) {
		last unless $sel->can_read($end - time());
		my $n = $s->sysread($r, 4096, length $r);
		last unless $n;
		if ($r =~ /\x0d\x0a\x0d\x0a/) {
			my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $r, 2;
			my ($len) = $head =~ /\x0d\x0aContent-Length: (\d+)/i;
			last if defined $len && length $body >= $len;
		}
	}
	return $r;
}

sub post {
	my ($uri) = @_;
	my $s = connect_to();
	$s->syswrite("POST $uri HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a"
		. "Content-Length: 1000000\x0d\x0a\x0d\x0a" . ('x' x 10));
	answer($s);
	return $s;
}

sub keepalive {
	my ($uri) = @_;
	my $s = connect_to();
	$s->syswrite("GET $uri HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a");
	answer($s);
	return $s;
}

###############################################################################
