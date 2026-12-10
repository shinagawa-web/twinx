#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use MIME::Base64;
use POSIX ();
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $n = CRLF;
my @imap = ('* OK ready', '+ go on', '+ go on');
my @smtp = ('220 ready', "250-mx$n" . '250 hello', '220 again', '250 hello');

my @cases = (
	['greeting', 'imap', ['* BYE not now'], '* BYE not now'],
	['greeting of two lines', 'imap', ["* BYE one$n* BYE two"],
		"* BYE one$n* BYE two"],
	['LOGIN', 'imap', [@imap[0 .. 0], 'a01 NO login'], 'a01 NO login'],
	['user name', 'imap', [@imap[0 .. 1], 'a01 NO user'], 'a01 NO user'],
	['password', 'imap', [@imap, 'a01 NO password'], 'a01 NO password'],
	['password, untagged line first', 'imap',
		[@imap, "* CAPABILITY IMAP4$n" . 'a01 BAD password'],
		"* CAPABILITY IMAP4$n" . 'a01 BAD password'],
	['password, another tag', 'imap', [@imap, 'b02 NO password'],
		'b02 NO password'],
	['closed after LOGIN', 'imap', [@imap[0 .. 0]], ''],
	['second line in the greeting', 'imap',
		["* OK ready$n* second", '+ go on', '+ go on', 'a01 OK in', 'more'],
		'a01 OK in', 1],
	['greeting', 'pop3', ['-ERR busy'], '-ERR busy'],
	['user name', 'pop3', ['+OK ready', '-ERR user'], '-ERR user'],
	['password', 'pop3', ['+OK ready', '+OK', '-ERR password'],
		'-ERR password'],
	['closed after USER', 'pop3', ['+OK ready'], ''],
	['greeting', 'smtp', ['554 not now'], '554 not now'],
	['EHLO', 'smtp', [$smtp[0], "550-one$n" . '550 two'],
		"550-one$n" . '550 two'],
	['XCLIENT', 'smtp', [@smtp[0 .. 1], '550 xclient'], '550 xclient'],
	['client HELO', 'smtp', [@smtp[0 .. 2], '550 helo'], '550 helo'],
	['AUTH', 'smtp', [@smtp, '535 password'], '535 password'],
	['closed after EHLO', 'smtp', [$smtp[0]], ''],
	['MAIL FROM', 'none', [@smtp, '550 from'], '550 from'],
	['RCPT TO', 'none', [@smtp, '250 from', '550 to', 'more'], '550 to', 1],
);

my @waits = ('x', '-1', '+1', '1x', '1.5', '99999999999999999999', '0');

my $ok = "HTTP/1.0 200 OK$n";
my $internal = "* BAD internal server error$n closed";
my ($no_server, $no_header, $no_answer) = map { "auth http server AUTH $_" }
	('did not send server or port', 'sent invalid header in response',
	'sent invalid response');

my @answers = (
	['no server', "${ok}Auth-Status: OK${n}Auth-Port: 1$n$n", $no_server],
	['no port', "${ok}Auth-Status: OK${n}Auth-Server: 127.0.0.1$n$n", $no_server],
	['nothing', "$ok$n", $no_server],
	['wrong server', "${ok}Auth-Server: host${n}Auth-Port: 1$n$n",
		'auth http server AUTH sent invalid server address:"host"'],
	(map { ["port $_", "${ok}Auth-Server: 127.0.0.1${n}Auth-Port: $_$n$n",
		"auth http server AUTH sent invalid server port:\"$_\""] }
		('0', '65536', 'x', '+1')),
	['space in a name', "${ok}Auth Status: OK$n$n", $no_header],
	['no name', "${ok}: OK$n$n", $no_header],
	['CR in a value', "${ok}Auth-Status: O\rK$n$n", $no_header],
	['no HTTP', "200 OK$n$n", $no_header],
	['CR in the status line', "HTTP/1.0 200\rOK$n$n", $no_answer],
	['another login', "${ok}Auth-User: other$n$n", $no_server, 'other'],
	['unfinished', "${ok}Auth-Status: OK$n", ''],
	['failed', "${ok}Auth-Status: No such user$n$n",
		'client login failed: "No such user"', undef, 'a01 NO No such user'],
	['failed, LF only', "HTTP/1.0 200 OK\nAuth-Status:No  \n\n",
		'client login failed: "No"', undef, 'a01 NO No'],
);

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp http map rewrite/)
	->plan(4 * @cases + @waits + 2 * @answers + 13)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
    error_log  %%TESTDIR%%/mail.log info;
    timeout    10s;
    smtp_auth  plain none;
    proxy_smtp_auth  on;

    server {
        listen     127.0.0.1:8143;
        protocol   imap;
        proxy_pass_error_message  on;
    }

    server {
        listen     127.0.0.1:8144;
        protocol   imap;
    }

    server {
        listen     127.0.0.1:8110;
        protocol   pop3;
        proxy_pass_error_message  on;
    }

    server {
        listen     127.0.0.1:8111;
        protocol   pop3;
    }

    server {
        listen     127.0.0.1:8025;
        protocol   smtp;
        proxy_pass_error_message  on;
    }

    server {
        listen     127.0.0.1:8026;
        protocol   smtp;
    }

    server {
        listen     127.0.0.1:8145;
        protocol   imap;
        auth_http  http://127.0.0.1:8080/wait;
    }

    server {
        listen     127.0.0.1:8146;
        protocol   imap;
        auth_http  http://127.0.0.1:8080/ok;
        proxy_pass_error_message  on;
    }

    server {
        listen     127.0.0.1:8147;
        protocol   imap;
        auth_http  http://127.0.0.1:8082/;
        proxy_pass_error_message  on;
    }

    server {
        listen     127.0.0.1:8148;
        protocol   imap;
        proxy_buffer  64;
    }

    server {
        listen     127.0.0.1:8149;
        protocol   imap;
        imap_auth  external;
    }

    server {
        listen     127.0.0.1:8027;
        protocol   smtp;
        smtp_auth  external;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $http_auth_user$http_auth_smtp_from $backend {
        ~(?<addr>127\.0\.1\.\d+)  $addr;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /auth {
            add_header Auth-Status OK;
            add_header Auth-Server $backend;
            add_header Auth-Port %%PORT_8081%%;
            return 204;
        }

        location = /wait {
            add_header Auth-Status "Invalid login";
            add_header Auth-Wait $http_auth_pass;
            return 204;
        }

        location = /ok {
            add_header Auth-Status OK;
            add_header Auth-Wait bad;
            add_header Auth-Server $backend;
            add_header Auth-Port %%PORT_8081%%;
            return 204;
        }
    }
}

EOF

my @long = ('* OK ' . 'x' x 5000);

$t->run_daemon(\&backend_daemon, port(8081),
	[(map { $_->[2] } @cases), \@long, \@smtp]);
$t->run_daemon(\&auth_daemon, port(8082), [map { $_->[1] } @answers]);
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

my %ports = (imap => [8143, 8144], pop3 => [8110, 8111], smtp => [8025, 8026],
	none => [8025, 8026]);

my %internal = (imap => '* BAD internal server error',
	pop3 => '-ERR internal server error',
	smtp => '451 4.3.2 Internal server error',
	none => '451 4.3.2 Internal server error');

for my $i (0 .. $#cases) {
	my ($name, $protocol, undef, $says, $on) = @{$cases[$i]};
	my $internal = "$internal{$protocol}$n closed";
	my $passed = $says eq '' ? $internal : "$says$n closed";
	$passed = "$says${n}more$n closed" if $on;

	my ($with, $without) = map { logs_in($protocol, $_, '127.0.1.' . ($i + 1),
		'secret', $on) } @{$ports{$protocol}};
	is($with, $passed, "$protocol, $name, message passed");
	is($without, $on ? $passed : $internal, "$protocol, $name, message not passed");
}

is(logs_in('imap', 8145, 'user', $_), "a01 NO Invalid login$n closed",
	"Auth-Wait $_") for @waits;
is(logs_in('imap', 8145, 'user', '1', 0, 'a02 LOGOUT'),
	"a01 NO Invalid login$n* BYE${n}a02 OK completed$n closed", 'Auth-Wait 1');
is(logs_in('imap', 8146, '127.0.1.1', 'secret'), "* BYE not now$n closed",
	'invalid Auth-Wait beside OK');

for my $i (0 .. $#answers) {
	my ($name, undef, undef, undef, $says) = @{$answers[$i]};
	is(logs_in('imap', 8147, "user$i", 'secret'),
		$says ? "$says$n closed" : $internal, "auth_http, $name");
}

my ($long, $external) = map { '127.0.1.' . (@cases + $_) } 1, 2;

is(logs_in('imap', 8148, $long, 'secret'), $internal, 'too long line');
is(logs_in('imap', 8144, $long, 'secret'), $internal, 'longer line');
is(logs_in('smtp', 8027, $external, undef), "$internal{smtp}$n closed",
	'no password for the backend');
is(logs_in('external', 8149, $external, undef), $internal,
	'no password from auth_http');

select undef, undef, undef, 0.2;

my $log = $t->read_file('mail.log');
my @records = grep { /upstream sent|no password|auth http server|login failed/ }
	split /^(?=\d{4}\/\d\d\/\d\d )/m, $log;
my $reading = 'reading response from upstream';

for my $i (0 .. $#cases) {
	my ($name, $protocol, undef, $says, $on) = @{$cases[$i]};
	my $addr = '127.0.1.' . ($i + 1);
	$says =~ s/^.*\r\n//s if $name =~ /untagged/;
	$says =~ s/^a01 // if $name =~ /^password/;

	for my $n (0, 1) {
		my $port = $ports{$protocol}[$n];
		my $text = $says eq '' || $on ? '' : ($n ? 'error' : 'info')
			. ": upstream sent invalid response: \"$says\" while $reading"
			. of($port, $protocol eq 'none' ? '' : $addr) . up($addr);
		is(logged($port, up($addr)), $text, "$protocol $port, $name, log");
	}
}

for my $i (0 .. $#answers) {
	my ($name, undef, $text, $login) = @{$answers[$i]};
	$login = "user$i" unless defined $login;
	my $auth = '127.0.0.1:' . port(8082);
	$text =~ s/AUTH/$auth/;
	$text = ($text =~ /^client/ ? 'info' : 'error')
		. ": $text while in http auth state" . of(8147, $login) if $text;
	is(logged(8147, "login: \"$login\""), $text, "auth_http, $name, log");
}

is(logged(8148, up($long)), 'error: upstream sent too long response line: "* OK '
	. 'x' x 58 . "\" while $reading" . of(8148, $long) . up($long),
	'too long line, log');

my ($cut) = grep { /too long response line: "\* OK x{1000}/ } @records;
is(length($cut || ''), 2048, 'longer line, cut in the log');
like($cut || '', qr/ \[error\] \S+ \*\d+ upstream sent too long response line: "\* OK x+\n$/,
	'longer line, log');

is(logged(8027, up($external)), 'error: no password available while sending AUTH'
	. ' to upstream' . of(8027, $external) . up($external),
	'no password for the backend, log');
is(logged(8149, $external), 'error: auth http server 127.0.0.1:' . port(8080)
	. ' did not send password while in http auth state' . of(8149, $external),
	'no password from auth_http, log');

is(logged(8145, 'login: "user"'), join("\n", ('info: client login failed:'
	. ' "Invalid login" while in http auth state' . of(8145, 'user'))
	x (@waits + 1)), 'failed logins, log');

unlike($log, qr/secret|c2VjcmV0|AUTH PLAIN/, 'no password in the log');

sub of {
	my ($port, $login) = @_;
	return ', client: 127.0.0.1, server: 127.0.0.1:' . port($port)
		. ($login ne '' ? ", login: \"$login\"" : '');
}

sub up {
	my ($addr) = @_;
	return ", upstream: $addr:" . port(8081);
}

sub logged {
	my ($port, $has) = @_;
	my $server = 'server: 127.0.0.1:' . port($port);
	return join "\n", map { s/\n$//; s/^\S+ \S+ \[(\w+)\] \S+ \*\d+ /$1: /; $_ }
		grep { /\Q$server\E\b/ && index($_, $has) >= 0 } map { "$_" } @records;
}

sub logs_in {
	my ($protocol, $port, $login, $pass, $on, $next) = @_;

	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to $protocol: $!\n";

	line($s);

	my @says = $protocol eq 'imap' ? ("a01 LOGIN $login $pass")
		: $protocol eq 'external' ? ('a01 AUTHENTICATE EXTERNAL',
			encode_base64($login, ''))
		: $protocol eq 'pop3' ? ("USER $login", "PASS $pass")
		: $protocol eq 'smtp' ? ('HELO example.com', defined $pass
			? 'AUTH PLAIN ' . encode_base64("\0$login\0$pass", '')
			: 'AUTH EXTERNAL ' . encode_base64($login, ''))
		: ('HELO example.com', "MAIL FROM:<a\@$login>", 'RCPT TO:<b@example.com>');

	while (@says) {
		$s->syswrite(shift(@says) . CRLF);
		line($s) if @says;
	}

	my $got = '';
	if ($on || $next) {
		$got .= line($s);
		$s->syswrite(($next || 'NOOP') . CRLF);
	}

	while (IO::Select->new($s)->can_read(3)) {
		$s->sysread($got, 4096, length $got) or return "$got closed";
	}

	return "$got open";
}

sub line {
	my ($s) = @_;
	my $line = '';
	while ($line !~ /\n/ && IO::Select->new($s)->can_read(5)) {
		$s->sysread($line, 1, length $line) or last;
	}
	return $line;
}

sub auth_daemon {
	my ($port, $answers) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	while (my $s = $server->accept()) {
		my $request = '';
		while ($request !~ /\r\n\r\n/) {
			$s->sysread($request, 4096, length $request) or last;
		}
		my ($case) = $request =~ /^Auth-User: user(\d+)\r$/m;
		$s->syswrite($answers->[$case]) if defined $case;
		passes_event_loop() if defined $case && $answers->[$case] !~ /\n\r?\n$/;
		close $s;
	}
}

sub passes_event_loop {
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080))
		or die "Can't connect to http: $!\n";

	$s->syswrite("GET /auth HTTP/1.0$n$n");
	die "No answer from http\n" if line($s) eq '';
}

sub backend_daemon {
	my ($port, $scripts) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "0.0.0.0:$port",
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{CHLD} = 'IGNORE';

	while (my $s = $server->accept()) {
		my ($case) = $s->sockhost() =~ /^127\.0\.1\.(\d+)$/;
		my $pid = defined $case ? fork() : 1;
		die "Unable to fork(): $!\n" unless defined $pid;

		if ($pid == 0) {
			close $server;
			my @says = @{$scripts->[$case - 1]};

			$s->syswrite(shift(@says) . CRLF);
			while (line($s) ne '') {
				last unless @says;
				$s->syswrite(shift(@says) . CRLF);
				last if !@says && $scripts->[$case - 1][-1] eq 'more';
			}
			close $s;
			POSIX::_exit(0);
		}

		close $s;
	}
}
