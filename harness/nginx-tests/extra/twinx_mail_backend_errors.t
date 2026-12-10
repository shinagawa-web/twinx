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

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp http map rewrite/)
	->plan(2 * @cases + @waits + 2)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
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

$t->run_daemon(\&backend_daemon, port(8081), [map { $_->[2] } @cases]);
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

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

sub logs_in {
	my ($protocol, $port, $login, $pass, $on, $next) = @_;

	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to $protocol: $!\n";

	line($s);

	my @says = $protocol eq 'imap' ? ("a01 LOGIN $login $pass")
		: $protocol eq 'pop3' ? ("USER $login", "PASS $pass")
		: $protocol eq 'smtp' ? ('HELO example.com',
			'AUTH PLAIN ' . encode_base64("\0$login\0$pass", ''))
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
