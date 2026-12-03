#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the trap of array
# directives such as add_header and proxy_set_header. An inner level (server,
# location, "if" in location) with any of its own drops every one set at the
# outer levels.
# On nginx each case sends a request and checks which headers come back, or
# reach the upstream, showing whether the trap happens. On twinx each case
# runs "twinx check" and checks that it warns exactly when the trap happens.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(12);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

unless ($twinx) {
	$t->run_daemon(\&http_daemon, port(8081));
	$t->waitforsocket('127.0.0.1:' . port(8081));
}

###############################################################################

# each: a name, whether it falls into the trap, the http block's contents, a
# request, where to look ("response" headers, or those the "upstream" got) and
# what nginx gives there

my $up = 'proxy_pass http://127.0.0.1:8081;';

my @cases = (
	'http to server', 1, <<"END", '/', 'response', 'X-B: b',
    add_header X-A a;
    server { listen 127.0.0.1:8080; add_header X-B b; location / { return 200; } }
END
	'server to location', 1, <<"END", '/', 'response', 'X-B: b',
    server { listen 127.0.0.1:8080; add_header X-A a; location / { add_header X-B b; return 200; } }
END
	'location to if', 1, <<"END", '/?i=1', 'response', 'X-B: b',
    server { listen 127.0.0.1:8080;
        location / { add_header X-A a; if (\$arg_i) { add_header X-B b; return 200; } return 200; } }
END
	'proxy_set_header', 1, <<"END", '/', 'upstream', 'X-B: b',
    server { listen 127.0.0.1:8080; proxy_set_header X-A a; location / { proxy_set_header X-B b; $up } }
END
	'always', 1, <<"END", '/', 'response', 'X-B: b',
    add_header X-A a always;
    server { listen 127.0.0.1:8080; location / { add_header X-B b always; return 404; } }
END
	'one of two repeated', 1, <<"END", '/', 'response', 'X-A: a2',
    add_header X-A a; add_header X-C c;
    server { listen 127.0.0.1:8080; location / { add_header X-A a2; return 200; } }
END

	'no own ones', 0, <<"END", '/', 'response', 'X-A: a',
    add_header X-A a;
    server { listen 127.0.0.1:8080; location / { return 200; } }
END
	'no outer ones', 0, <<"END", '/', 'response', 'X-B: b',
    server { listen 127.0.0.1:8080; location / { add_header X-B b; return 200; } }
END
	'outer ones repeated', 0, <<"END", '/', 'response', 'X-A: a, X-B: b',
    server { listen 127.0.0.1:8080; add_header X-A a;
        location / { add_header X-A a; add_header X-B b; return 200; } }
END
	'add_header_inherit merge', 0, <<"END", '/', 'response', 'X-A: a, X-B: b',
    add_header X-A a;
    server { listen 127.0.0.1:8080; location / { add_header_inherit merge; add_header X-B b; return 200; } }
END
	'another directive', 0, <<"END", '/', 'response', 'X-A: a',
    add_header X-A a;
    server { listen 127.0.0.1:8080; location / { proxy_set_header X-B b; $up } }
END
	'if without own ones', 0, <<"END", '/?i=1', 'response', 'X-A: a',
    server { listen 127.0.0.1:8080;
        location / { add_header X-A a; if (\$arg_i) { return 200; } return 200; } }
END
);

my ($right, $total) = (0, 0);
my ($warned, $trapped, $quiet, $clean) = (0, 0, 0, 0);

while (my ($name, $trap, $conf, $uri, $where, $nginx) = splice @cases, 0, 6) {
	my $what = ($trap ? 'trap, ' : 'no trap, ') . $name;
	$total++;
	if ($twinx) {
		my $warns = check($t, $conf) ? 1 : 0;
		$trap ? $trapped++ : $clean++;
		$warned++ if $trap && $warns;
		$quiet++ if !$trap && !$warns;
		is($warns ? 'warns' : 'quiet', $trap ? 'warns' : 'quiet', $what);
		next;
	}
	start($t, $conf);
	$right++ if is(fields($uri, $where), $nginx, $what);
}

if ($twinx) {
	note("warns on $warned of $trapped in the trap, "
		. "quiet on $quiet of $clean not in it");
} else {
	note("$right of $total as expected");
}

# Test::Nginx's own checks at exit (no alerts) read the log of a server it
# started: on twinx, start it once on the last case's configuration

eval { $t->run(); } if $twinx;

###############################################################################

sub conf {
	my ($conf) = @_;
	return <<'END' . $conf . "}\n";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

END
}

sub start {
	my ($t, $conf) = @_;

	$t->stop();
	$t->write_file_expand('nginx.conf', conf($conf));
	eval { $t->run(); };
}

# whether "twinx check" warns that an array directive's entries are dropped

sub check {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', conf($conf));
	my $out = `cd $d && $Test::Nginx::NGINX check $d/nginx.conf 2>&1`;
	return $out =~ /^warning: .* is dropped by /m;
}

sub fields {
	my ($uri, $where) = @_;
	my $r = http_get($uri);
	return undef unless defined $r && $r =~ /^(.*?)\x0d\x0a\x0d\x0a(.*)$/s;
	my ($head, $body) = ($1, $2);
	return $body if $where eq 'upstream';
	return join ', ', sort { $a cmp $b } grep { /^X-/ } split /\x0d\x0a/, $head;
}

# answers with the X- request headers it got, sorted, as its body

sub http_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my @got;

		while (<$client>) {
			last if (/^\x0d?\x0a?$/);
			s/\x0d?\x0a$//;
			push @got, $_ if /^X-/;
		}

		my $body = join ', ', sort { $a cmp $b } @got;
		print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n"
			. "Content-Length: " . length($body) . "\r\n\r\n$body";
		close $client;
	}
}

###############################################################################
