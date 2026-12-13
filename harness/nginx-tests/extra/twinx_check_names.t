#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi stream stream_return mail imap/);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

my @cases = (
	'http listen', 'a.invalid',
	'http { %%TEST_GLOBALS_HTTP%% server { listen a.invalid:8080; } }',
	'host not found in "a.invalid:8080" of the "listen" directive',
	'upstream server', 'b.invalid',
	'http { %%TEST_GLOBALS_HTTP%% upstream u { server b.invalid; }'
	. " server { listen 127.0.0.1:8080;\nlocation / { proxy_pass http://u; } } }",
	'host not found in upstream "b.invalid"',
	'proxy_pass', 'c.invalid',
	'http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080;'
	. "\nlocation / { proxy_pass http://c.invalid:8081/x; } } }",
	'host not found in upstream "c.invalid"',
	'fastcgi_pass', 'd.invalid',
	'http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080;'
	. "\nlocation / { fastcgi_pass d.invalid:9000; } } }",
	'host not found in upstream "d.invalid"',
	'stream listen', 'e.invalid',
	'stream { %%TEST_GLOBALS_STREAM%% server { listen e.invalid:8081; return 1; } }',
	'host not found in "e.invalid:8081" of the "listen" directive',
	'stream proxy_pass', 'f.invalid',
	'stream { %%TEST_GLOBALS_STREAM%% server { listen 127.0.0.1:8081;'
	. "\nproxy_pass f.invalid:9000; } }",
	'host not found in upstream "f.invalid"',
	'listen port range', 'g.invalid',
	'http { %%TEST_GLOBALS_HTTP%% server { listen g.invalid:8080-8090; } }',
	'host not found in "g.invalid:8080-8090" of the "listen" directive',
	'mail listen', 'h.invalid',
	'mail { auth_http 127.0.0.1:8084/auth; server {'
	. "\nlisten h.invalid:8143; protocol imap; } }",
	'host not found in "h.invalid:8143" of the "listen" directive',
	'auth_http', 'i.invalid',
	"mail {\nauth_http http://i.invalid:9000/auth;"
	. ' server { listen 127.0.0.1:8143; protocol imap; } }',
	'host not found in auth_http "i.invalid:9000/auth"',
	'http access_log syslog', 'j.invalid',
	'http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080;'
	. "\naccess_log syslog:server=j.invalid:5140; } }",
	'host not found in syslog server "j.invalid:5140"',
	'error_log syslog', 'k.invalid',
	'error_log syslog:server=k.invalid,tag=t;',
	'host not found in syslog server "k.invalid"',
	'stream access_log syslog', 'l.invalid',
	'stream { %%TEST_GLOBALS_STREAM%% log_format s $status;'
	. ' server { listen 127.0.0.1:8081; return 1;'
	. "\naccess_log syslog:server=l.invalid s; } }",
	'host not found in syslog server "l.invalid"',
	'mail error_log syslog', 'm.invalid',
	'mail { auth_http 127.0.0.1:8084/auth;'
	. "\nerror_log syslog:server=m.invalid;"
	. ' server { listen 127.0.0.1:8143; protocol imap; } }',
	'host not found in syslog server "m.invalid"',
	'localhost in mail and syslog', undef,
	'error_log syslog:server=localhost;'
	. ' mail { auth_http localhost:8084/auth; server { listen localhost:8143;'
	. ' protocol imap; } }',
	'ok',
	'auth_http IPv6 without port', undef,
	'mail { auth_http http://[::1]/auth;'
	. ' server { listen 127.0.0.1:8143; protocol imap; } }',
	'ok',
	'localhost', undef,
	'http { %%TEST_GLOBALS_HTTP%% upstream u { server localhost:8082; }'
	. ' server { listen localhost:8080; location / { proxy_pass http://u; }'
	. ' location /p { proxy_pass http://localhost:8083; }'
	. ' location /f { fastcgi_pass localhost:9000; } } }'
	. ' stream { %%TEST_GLOBALS_STREAM%% server { listen localhost:8081; return 1; } }',
	'ok',
);

my @unix = (
	'syslog unix socket',
	'error_log syslog:server=unix:/dev/log;'
	. ' http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080;'
	. ' access_log syslog:server=unix:/var/run/log.sock; } }',
	'auth_http unix socket',
	'mail { auth_http unix:/run/auth.sock:/auth;'
	. ' server { listen 127.0.0.1:8143; protocol imap; } }',
);

my $long = '/' . ('a' x 107);

my @refused = (
	'syslog empty unix path', 'server=unix:;',
	"\nerror_log syslog:server=unix:;",
	'no path in the unix domain socket in syslog server "unix:"',
	'syslog long unix path', 'server=unix:/',
	"\nerror_log syslog:server=unix:$long;",
	"too long path in the unix domain socket in syslog server \"unix:$long\"",
	'auth_http empty unix path', 'auth_http unix:;',
	"mail {\nauth_http unix:; server { listen 127.0.0.1:8143; protocol imap; } }",
	'no path in the unix domain socket in auth_http "unix:"',
	'auth_http long unix path', 'auth_http unix:/',
	"mail {\nauth_http unix:$long:/auth;"
	. ' server { listen 127.0.0.1:8143; protocol imap; } }',
	"too long path in the unix domain socket in auth_http \"unix:$long:/auth\"",
);

my @ways = $twinx ? ('-t', 'check', 'check --offline') : ('-t');
my @checks = $twinx ? ('check', 'check --offline') : ('-t');

$t->plan(@cases / 4 * @ways + @unix / 2 * @checks + @refused / 4 * @ways);

for (my $i = 0; $i < @cases; $i += 4) {
	my ($name, $needle, $block, $want) = @cases[$i .. $i + 3];
	for my $way (@ways) {
		my ($got, $line) = said($t, $block, $way, $needle);
		if ($way eq 'check --offline' || !defined $needle) {
			is($got, 'ok', "$way, $name");
		} else {
			is($got, "$want at $line", "$way, $name");
		}
	}
}

for (my $i = 0; $i < @unix; $i += 2) {
	my ($name, $block) = @unix[$i .. $i + 1];
	for my $way (@checks) {
		my ($got) = said($t, $block, $way, undef);
		is($got, 'ok', "$way, $name");
	}
}

for (my $i = 0; $i < @refused; $i += 4) {
	my ($name, $needle, $block, $want) = @refused[$i .. $i + 3];
	for my $way (@ways) {
		my ($got, $line) = said($t, $block, $way, $needle);
		is($got, "$want at $line", "$way, $name");
	}
}

sub said {
	my ($t, $block, $way, $needle) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', <<"EOF");
%%TEST_GLOBALS%%

events {
}

$block
EOF

	my $line = 0;
	if (defined $needle) {
		my @lines = split /\n/, $t->read_file('test.conf');
		for my $n (0 .. $#lines) {
			if (index($lines[$n], $needle) >= 0) {
				$line = $n + 1;
				last;
			}
		}
	}

	my @run = $way eq '-t'
		? ('-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
		: ((split / /, $way), "$d/test.conf");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, @run) or POSIX::_exit(1);
	}

	my $status;
	for (1 .. 1500) {
		if (waitpid($pid, WNOHANG) != 0) {
			$status = $?;
			last;
		}
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	my $err = $t->read_file('test.err');
	return ('ok', $line) if $err =~ /test is successful/;
	return ('ok', $line) if $way ne '-t' && defined $status && $status == 0;
	my $said = $way ne '-t' && $err =~ /^twinx: (.*)$/m ? $1
		: $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
	$said =~ s/ in \Q$d\E\/test\.conf:(\d+)$/ at $1/;
	return ($said, $line);
}

###############################################################################
