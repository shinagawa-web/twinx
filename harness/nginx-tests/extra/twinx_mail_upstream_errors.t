#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use MIME::Base64;
use POSIX ();
use Socket qw/ SOL_SOCKET SO_LINGER CRLF /;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp http map rewrite/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/mail/auth;
    error_log  %%TESTDIR%%/mail.log info;
    timeout    1s;

    server {
        listen     127.0.0.1:8143;
        protocol   imap;
    }

    server {
        listen     127.0.0.1:8110;
        protocol   pop3;
    }

    server {
        listen     127.0.0.1:8025;
        protocol   smtp;
    }

    server {
        listen     127.0.0.1:8144;
        protocol   imap;
        proxy_protocol  on;
    }

    server {
        listen     127.0.0.1:8145;
        protocol   imap;
        timeout    3s;
    }

    server {
        listen     127.0.0.1:8146;
        protocol   imap;
        auth_http  http://127.0.0.1:8082/auth;
    }

    server {
        listen     127.0.0.1:8147;
        protocol   imap;
        auth_http  http://127.255.255.255:8082/auth;
    }

    server {
        listen     127.0.0.1:8148;
        protocol   imap;
        auth_http  http://127.0.0.1:8083/auth;
        auth_http_timeout  1s;
    }

    server {
        listen     127.0.0.1:8149;
        protocol   imap;
        auth_http  http://127.0.0.1:8090/auth;
    }

    server {
        listen     127.0.0.1:8150;
        protocol   imap;
        auth_http  http://127.0.0.1:8091/auth;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $http_auth_user $backend {
        default      127.0.0.1;
        unreachable  127.255.255.255;
    }

    map $http_auth_protocol:$http_auth_user $backend_port {
        default      %%PORT_8082%%;
        ~:silent$    %%PORT_8083%%;
        ~:closes$    %%PORT_8084%%;
        ~:resets$    %%PORT_8085%%;
        imap:greets  %%PORT_8086%%;
        pop3:greets  %%PORT_8087%%;
        smtp:greets  %%PORT_8088%%;
        ~:part$      %%PORT_8089%%;
        ~:late$      %%PORT_8092%%;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /mail/auth {
            add_header Auth-Status OK;
            add_header Auth-Server $backend;
            add_header Auth-Port $backend_port;
            return 204;
        }
    }
}

EOF

my %does = (
	8083 => sub { sleep 10 },
	8084 => sub { },
	8085 => sub { reset_on_close($_[0]) },
	8086 => sub { says($_[0], '* OK ready' . CRLF); sleep 10 },
	8087 => sub { says($_[0], '+OK ready' . CRLF); sleep 10 },
	8088 => sub { says($_[0], '220 ready' . CRLF); sleep 10 },
	8089 => sub { says($_[0], '* OK rea'); sleep 10 },
	8090 => sub { asked($_[0]) },
	8091 => sub { asked($_[0]); reset_on_close($_[0]) },
	8092 => sub { sleep 2; says($_[0], '* OK ready' . CRLF); sleep 10 },
);

$t->run_daemon(\&daemon, port($_), $does{$_}) for sort keys %does;
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for sort keys %does;

my ($reading, $connecting)
	= ('reading response from upstream', 'connecting to upstream');
my ($refused, $reset, $late) = ('(111: Connection refused)',
	'(104: Connection reset by peer)', '(110: Connection timed out)');
my $broadcast = '127.255.255.255:' . port(8082);

my %said = (imap => '* BAD internal server error',
	pop3 => '-ERR internal server error',
	smtp => '451 4.3.2 Internal server error');

my %first = (imap => 'sending LOGIN command to upstream',
	pop3 => 'sending user name to upstream',
	smtp => 'sending HELO/EHLO to upstream');

my %greets = (imap => 8086, pop3 => 8087, smtp => 8088);

my @cases;

for (['imap', 8143], ['pop3', 8110], ['smtp', 8025]) {
	my ($protocol, $port) = @$_;
	push @cases,
		[$protocol, $port, 'refused', "error: recv() failed $refused while $reading", up(8082)],
		[$protocol, $port, 'unreachable', "error: connect() to $broadcast failed"
			. " (101: Network is unreachable) while $connecting", ", upstream: $broadcast"],
		[$protocol, $port, 'silent', "info: upstream timed out $late while $connecting", up(8083)],
		[$protocol, $port, 'closes', ''],
		[$protocol, $port, 'resets', "error: recv() failed $reset while $reading", up(8085)],
		[$protocol, $port, 'greets', "info: upstream timed out $late while $first{$protocol}",
			up($greets{$protocol})],
		[$protocol, $port, 'part', "info: upstream timed out $late while $reading", up(8089)];
}

my $header = 'sending PROXY protocol header to upstream';
my $auth = 'in http auth state';

push @cases,
	['imap', 8144, 'refused', "error: send() failed $refused while $header", up(8082)],
	['imap', 8144, 'silent', "info: upstream timed out $late while $header", up(8083)],
	['imap', 8146, 'auth', "error: recv() failed $refused while $auth", ''],
	['imap', 8147, 'auth', "error: connect() to $broadcast failed"
		. " (101: Network is unreachable) while $auth", ''],
	['imap', 8148, 'auth', 'error: auth http server 127.0.0.1:' . port(8083)
		. " timed out $late while $auth", ''],
	['imap', 8149, 'auth', ''],
	['imap', 8150, 'auth', "error: recv() failed $reset while $auth", ''];

$t->plan(2 * @cases + 2);

my @open = map { logs_in($_->[0], $_->[1], $_->[2]) } @cases;

for my $n (0 .. $#cases) {
	my ($protocol, $port, $login) = @{$cases[$n]};
	is(answer($open[$n]), $said{$protocol}, "$protocol $port $login, answer");
}

my $start = time();
my $s = logs_in('imap', 8145, 'late');
is(answer($s), $said{imap}, 'one timeout for connecting and logging in, answer');
cmp_ok(time() - $start, '<', 4.5, 'one timeout for connecting and logging in');

select undef, undef, undef, 0.2;

my @lines = split /\n/, $t->read_file('mail.log');

for my $case (@cases) {
	my ($protocol, $port, $login, $text, $upstream) = @$case;
	my $of = 'client: 127.0.0.1, server: 127.0.0.1:' . port($port)
		. ", login: \"$login\"";
	my @found = map { /\[(\w+)\] \d+#\d+: \*\d+ (.*)$/ ? "$1: $2" : $_ }
		grep { index($_, $of) >= 0 } @lines;
	is(join("\n", @found), $text ? "$text, $of$upstream" : '',
		"$protocol $port $login, log");
}

sub up {
	my ($port) = @_;
	return ', upstream: 127.0.0.1:' . port($port);
}

sub logs_in {
	my ($protocol, $port, $login) = @_;

	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to $protocol: $!\n";

	answer($s);

	if ($protocol eq 'imap') {
		says($s, "a01 LOGIN $login secret" . CRLF);

	} elsif ($protocol eq 'pop3') {
		says($s, "USER $login" . CRLF);
		answer($s);
		says($s, 'PASS secret' . CRLF);

	} else {
		says($s, 'HELO example.com' . CRLF);
		answer($s);
		says($s, 'AUTH PLAIN ' . encode_base64("\0$login\0secret", '') . CRLF);
	}

	return $s;
}

sub says {
	my ($s, $text) = @_;
	$s->syswrite($text);
}

sub answer {
	my ($s) = @_;
	my $line = '';
	while ($line !~ /\n/ && IO::Select->new($s)->can_read(8)) {
		$s->sysread($line, 1024, length $line) or last;
	}
	$line =~ s/\r?\n.*//s;
	return $line;
}

sub asked {
	my ($s) = @_;
	my $request = '';
	while ($request !~ /\r\n\r\n/) {
		$s->sysread($request, 4096, length $request) or last;
	}
}

sub reset_on_close {
	my ($s) = @_;
	setsockopt($s, SOL_SOCKET, SO_LINGER, pack('ii', 1, 0));
}

sub daemon {
	my ($port, $does) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{CHLD} = 'IGNORE';

	while (my $s = $server->accept()) {
		my $pid = fork();
		die "Unable to fork(): $!\n" unless defined $pid;

		if ($pid == 0) {
			close $server;
			$does->($s);
			close $s;
			POSIX::_exit(0);
		}

		close $s;
	}
}
