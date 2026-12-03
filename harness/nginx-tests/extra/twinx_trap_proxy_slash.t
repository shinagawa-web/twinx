#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the trailing slash trap of
# proxy_pass. With a URI part, proxy_pass replaces the part of the request URI
# that matched a prefix location with it, so a location and a URI part that
# disagree about the trailing slash glue the rest of the path on, or double the
# slash: "location /api/ { proxy_pass http://b/v1; }" sends /api/x as /v1x.
# On nginx each case sends a request through a recording upstream and checks
# the URI it got. On twinx each case runs "twinx check" and checks that it
# warns exactly when the trap happens.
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

my $t = Test::Nginx->new()->has(qw/http proxy/)->plan(12);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

unless ($twinx) {
	$t->run_daemon(\&http_daemon, port(8081));
	$t->waitforsocket('127.0.0.1:' . port(8081));
}

###############################################################################

# each: a name, whether it falls into the trap, the server's locations, a
# request, and the URI nginx sends upstream for it

my $b = 'http://127.0.0.1:8081';

my @cases = (
	'slash on the location only', 1,
	"location /api/ { proxy_pass $b/v1; }", '/api/x', '/v1x',
	'slash on the URI only', 1,
	"location /api { proxy_pass $b/; }", '/api/x', '//x',
	'slash on a longer URI only', 1,
	"location /api { proxy_pass $b/v1/; }", '/api/x', '/v1//x',
	'^~ location', 1,
	"location ^~ /static/ { proxy_pass $b/assets; }", '/static/a.css', '/assetsa.css',
	'root location', 1,
	"location / { proxy_pass $b/app; }", '/x', '/appx',
	'nested location', 1,
	"location / { location /api/ { proxy_pass $b/v1; } return 404; }", '/api/x', '/v1x',

	'both with a slash', 0,
	"location /api/ { proxy_pass $b/; }", '/api/x', '/x',
	'no URI part', 0,
	"location /api/ { proxy_pass $b; }", '/api/x', '/api/x',
	'neither with a slash', 0,
	"location /api { proxy_pass $b/v1; }", '/api/x', '/v1/x',
	'exact location', 0,
	"location = /api/ { proxy_pass $b/v1; }", '/api/', '/v1',
	'URI with variables', 0,
	"location /api/ { proxy_pass $b/v1\$request_uri; }", '/api/x', '/v1/api/x',
	'regex location without a URI part', 0,
	"location ~ ^/api/ { proxy_pass $b; }", '/api/x', '/api/x',
);

my ($right, $total) = (0, 0);
my ($warned, $trapped, $quiet, $clean) = (0, 0, 0, 0);

while (my ($name, $trap, $locations, $uri, $nginx) = splice @cases, 0, 5) {
	my $conf = "    server { listen 127.0.0.1:8080; $locations }\n";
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
	$right++ if is(sent($uri), $nginx, $what);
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

# whether "twinx check" warns about the trailing slash of a proxy_pass

sub check {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', conf($conf));
	my $out = `cd $d && $Test::Nginx::NGINX check $d/nginx.conf 2>&1`;
	return $out =~ /^warning: "proxy_pass .* sends a request for .* upstream as /m;
}

sub sent {
	my ($uri) = @_;
	my $r = http_get($uri);
	return undef unless defined $r && $r =~ /\x0d\x0a\x0d\x0a(.*)$/s;
	return $1;
}

# answers with the URI of the request line it got as its body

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

		my $body = '';

		while (<$client>) {
			$body = $1 if $body eq '' && /^\S+ (\S+) HTTP/;
			last if (/^\x0d?\x0a?$/);
		}

		print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n"
			. "Content-Length: " . length($body) . "\r\n\r\n$body";
		close $client;
	}
}

###############################################################################
