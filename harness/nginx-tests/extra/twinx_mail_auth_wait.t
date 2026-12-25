#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use MIME::Base64;
use POSIX ();
use Socket qw/ CRLF /;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
    auth_http_timeout  2s;
    error_log  %%TESTDIR%%/mail.log info;
    timeout    10s;

    server {
        listen     127.0.0.1:8143;
        protocol   imap;
        imap_auth  plain cram-md5;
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
        listen     127.0.0.1:8027;
        protocol   smtp;
        smtp_auth  none;
    }
}

EOF

my $n = CRLF;
my %listen = (imap => 8143, cram => 8143, pop3 => 8110, smtp => 8025,
	none => 8027);
my %backend = (imap => 8144, cram => 8144, pop3 => 8111, smtp => 8026,
	none => 8026);
my %welcome = (imap => 'a01 OK U secret', cram => 'a01 OK U secret',
	pop3 => '+OK U secret', smtp => '235 2.0.0 OK', none => '250 done');
my %refused = (imap => 'a01 NO ', pop3 => '-ERR ', smtp => '535 5.7.0 ');
my %internal = (imap => '* BAD internal server error',
	cram => '* BAD internal server error',
	pop3 => '-ERR internal server error',
	smtp => '451 4.3.2 Internal server error');

my $digest = 'd' x 32;
my $in = 'client logged in';
my $done = 'proxied session done';
my $auth = 'auth http server 127.0.0.1:' . port(8080);
my $state = ' while in http auth state';
my $wait = answer('WAIT', 'Auth-Wait: 1');
my $again = answer('WAIT');
my %ok = map { $_ => answer('OK', to($_)) } keys %backend;

my @cases;

for my $p ('imap', 'pop3', 'smtp', 'none') {
	push @cases, { name => "$p, WAIT and OK", protocol => $p, wait => 1,
		answers => [$wait, $ok{$p}] };
}

for my $p ('imap', 'pop3', 'smtp') {
	push @cases, { name => "$p, WAIT and a failure", protocol => $p, wait => 1,
		answers => [$wait, answer('denied')], got => $refused{$p} . 'denied',
		log => ['client login failed: "denied"' . $state] };
	push @cases, { name => "$p, too long", protocol => $p,
		answers => [sized($p, 1025)], got => $internal{$p}, log => [] };
}

push @cases, (
	{ name => 'OK at once', answers => [$ok{imap}] },
	{ name => 'WAIT twice', wait => 2, answers => [$wait, $wait, $ok{imap}] },
	{ name => 'WAIT many times without Auth-Wait', wait => 1, last => 1,
		answers => [($again) x 30, $wait, $ok{imap}] },
	{ name => 'OK after WAIT without Auth-Wait', wait => 1,
		answers => [$again, $ok{imap}, $ok{imap},
			answer('OK', 'Auth-Wait: 1', to('imap')), $ok{imap}] },
	{ name => 'failure with Auth-Wait after WAIT without', wait => 1,
		answers => [$again, answer('denied', 'Auth-Wait: 1'), $ok{imap}],
		log => ['client login failed: "denied"' . $state, $in, $done] },
	{ name => 'failure after WAIT without Auth-Wait',
		answers => [$again, answer('denied')], got => 'a01 NO denied',
		log => ['client login failed: "denied"' . $state] },
	{ name => 'WAIT with an invalid Auth-Wait', wait => 1,
		answers => [answer('WAIT', 'Auth-Wait: x'), $wait, $ok{imap}] },
	{ name => 'WAIT beside a failure',
		answers => [answer('WAIT', 'Auth-Status: denied')],
		got => 'a01 NO denied',
		log => ['client login failed: "denied"' . $state] },
	{ name => 'wait in lower case', answers => [answer('wait')],
		got => 'a01 NO wait', log => ['client login failed: "wait"' . $state] },
	{ name => 'WAIT with another login', wait => 1, login => 'X',
		answers => [answer('WAIT', 'Auth-Wait: 1', 'Auth-User: X',
			'Auth-Pass: changed'), $ok{imap}],
		asks => ['U secret 1', 'X changed 1'], got => 'a01 OK X changed' },
	{ name => 'cram-md5, WAIT and OK', protocol => 'cram', wait => 1,
		answers => [$wait, answer('OK', 'Auth-Pass: secret', to('cram'))],
		asks => ["U $digest 1", 'U  1'] },
	{ name => 'cram-md5, no password', protocol => 'cram',
		answers => [$ok{cram}], asks => ["U $digest 1"], got => $internal{cram},
		log => ["$auth did not send password$state"] },
	{ name => 'command during the wait', wait => 1, does => 'talk',
		answers => [$wait, $ok{imap}], got => "a01 OK U secret${n}echo a02 NOOP" },
	{ name => 'client gone during the wait', wait => 1, does => 'leave',
		answers => [$wait, $ok{imap}], got => undef },
	{ name => 'client closes the session', does => 'close',
		answers => [$ok{imap}], got => undef },
	{ name => 'backend refuses', pass => 'wrong', answers => [$ok{imap}],
		got => $internal{imap}, log => [] },
	{ name => '1023 bytes', answers => [sized('imap', 1023)] },
	{ name => '1024 bytes', answers => [sized('imap', 1024)] },
	{ name => '1024 bytes and a body',
		answers => [sized('imap', 1024) . 'x' x 3000] },
	{ name => '1024 bytes in pieces',
		answers => [[cut(sized('imap', 1024), 700)]] },
	{ name => '1025 bytes in pieces', got => $internal{imap}, log => [],
		answers => [[cut(sized('imap', 1025), 700)]] },
	{ name => '5000 bytes', got => $internal{imap}, log => [],
		answers => [sized('imap', 5000)] },
	{ name => 'too long, more sent later', got => $internal{imap}, log => [],
		answers => [[cut(sized('imap', 1025), 1024), 'open']], quick => 1 },
	{ name => 'too long, left open', got => $internal{imap},
		answers => [[sized('imap', 1100), 'open']],
		log => ["$auth timed out (110: Connection timed out)$state"] },
);

for my $i (0 .. $#cases) {
	my $case = $cases[$i];
	my $p = $case->{protocol} ||= 'imap';
	my $pass = $case->{pass} ||= 'secret';
	$case->{got} = $welcome{$p} unless exists $case->{got};
	$case->{log} ||= [$in, $done];
	$case->{asks} ||= [($p eq 'none' ? '  1' : "U $pass 1")
		x @{$case->{answers}}];

	for my $text ($case->{got}, @{$case->{asks}}, @{$case->{answers}}) {
		next if !defined $text || ref $text;
		$text =~ s/\bU\b/u$i/g;
		$text =~ s/\bX\b/x$i/g;
	}
}

$t->plan(3 * @cases + scalar(grep { $_->{wait} || $_->{quick} } @cases) + 1);

$t->run_daemon(\&auth_daemon, port(8080), $t->testdir() . '/asks',
	[map { $_->{answers} } @cases]);
$t->run_daemon(\&backend_daemon, port(8144), 'imap');
$t->run_daemon(\&backend_daemon, port(8111), 'pop3');
$t->run_daemon(\&backend_daemon, port(8026), 'smtp');
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8080, 8144, 8111, 8026;

my @logins = map { login_process($cases[$_], "u$_") } 0 .. $#cases;

for my $i (0 .. $#cases) {
	my ($name, $got, $quick) = @{$cases[$i]}{qw/ name got quick /};
	my ($took, $result) = split / /, join('', readline $logins[$i]), 2;
	is($result, defined $got ? "$got$n closed" : 'left', $name);
	cmp_ok($took, '<', 1.5, "$name, at once") if $quick;
}

select undef, undef, undef, 1.5;

my @asks = map { [split /\t/] } split /\n/, $t->read_file('asks');
my $log = $t->read_file('mail.log');
my @lines = grep { /logged in|session done|login failed|auth http server/ }
	split /\n/, $log;

for my $i (0 .. $#cases) {
	my ($name, $p, $wait) = @{$cases[$i]}{qw/ name protocol wait /};
	my @mine = grep { $_->[0] == $i } @asks;
	is(join("\n", map { $_->[2] } @mine), join("\n", @{$cases[$i]{asks}}),
		"$name, requests");

	if ($wait) {
		my $from = $cases[$i]{last} ? -2 : 0;
		my $took = @mine > 1 ? $mine[-1][1] - $mine[$from][1] : 0;
		ok($took > $wait - 0.1 && $took < $wait + 0.9, "$name, waited")
			or diag("took $took");
	}

	my $login = $cases[$i]{login} ? "x$i" : "u$i";
	my $of = ', client: 127.0.0.1, server: 127.0.0.1:' . port($listen{$p})
		. ($p eq 'none' ? '' : ", login: \"$login\"");
	my $up = ', upstream: 127.0.0.1:' . port($backend{$p});
	my @logged = map { s/^\S+ \S+ \[(\w+)\] \S+ \*\d+ /$1: /r }
		grep { $p eq 'none' ? index($_, $of) >= 0 : /login: "[ux]$i"/ } @lines;
	is(join("\n", @logged), join("\n", map { (/^auth/ ? 'error: ' : 'info: ')
		. $_ . $of . (/^(?:\Q$in\E|\Q$done\E)$/ ? $up : '') }
		@{$cases[$i]{log}}), "$name, log");
}

unlike($log, qr/secret|changed|wrong|c2VjcmV0|\Q$digest\E/, 'no password in the log');

sub answer {
	my ($status, @headers) = @_;
	return join CRLF, 'HTTP/1.0 200 OK', "Auth-Status: $status", @headers, '', '';
}

sub to {
	my ($protocol) = @_;
	return ('Auth-Server: 127.0.0.1', 'Auth-Port: ' . port($backend{$protocol}));
}

sub sized {
	my ($protocol, $size) = @_;
	my $short = answer('OK', to($protocol), 'Fill: ');
	return answer('OK', to($protocol), 'Fill: ' . 'x' x ($size - length $short));
}

sub cut {
	my ($text, $at) = @_;
	return (substr($text, 0, $at), substr($text, $at));
}

sub login_process {
	my ($case, $login) = @_;

	my $pid = open(my $from, '-|') // die "Unable to fork(): $!\n";
	return $from if $pid;

	my $start = time();
	my $result = eval { logs_in($case, $login) } // "died: $@";
	syswrite STDOUT, time() - $start . " $result";
	POSIX::_exit(0);
}

sub logs_in {
	my ($case, $login) = @_;
	my ($protocol, $pass, $does) = @{$case}{qw/ protocol pass does /};
	$does ||= '';

	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($listen{$protocol}))
		or die "Can't connect to $protocol: $!\n";

	line($s);

	my @says = $protocol eq 'imap' ? ("a01 LOGIN $login $pass")
		: $protocol eq 'cram' ? ('a01 AUTHENTICATE CRAM-MD5',
			encode_base64("$login $digest", ''))
		: $protocol eq 'pop3' ? ("USER $login", "PASS $pass")
		: $protocol eq 'smtp' ? ('HELO example.com',
			'AUTH PLAIN ' . encode_base64("\0$login\0$pass", ''))
		: ('HELO example.com', "MAIL FROM:<a\@$login>", 'RCPT TO:<b@example.com>');

	while (@says) {
		$s->syswrite(shift(@says) . CRLF);
		line($s) if @says;
	}

	if ($does eq 'leave') {
		select undef, undef, undef, 0.3;
		close $s;
		select undef, undef, undef, 1.2;
		return 'left';
	}

	if ($does eq 'talk') {
		select undef, undef, undef, 0.3;
		$s->syswrite('a02 NOOP' . CRLF);
	}

	my $got = line($s);
	$got .= line($s) if $does eq 'talk';

	if ($does eq 'close') {
		close $s;
		return 'left';
	}

	$s->syswrite('bye' . CRLF);

	while (IO::Select->new($s)->can_read(4)) {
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
	my ($port, $file, $answers) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	open my $asks, '>>', $file or die "Can't open $file: $!\n";
	$asks->autoflush(1);

	local $SIG{CHLD} = 'IGNORE';

	my %count;

	while (my $s = $server->accept()) {
		my $request = '';
		while ($request !~ /\r\n\r\n/) {
			$s->sysread($request, 4096, length $request) or last;
		}

		my ($case) = $request =~ /^Auth-(?:User: |SMTP-From: .*\@)[ux](\d+)/m
			or next;
		my ($user, $pass, $attempt) = map { $request =~ /^$_: (.*?)\r$/m ? $1 : '-' }
			'Auth-User', 'Auth-Pass', 'Auth-Login-Attempt';
		print $asks "$case\t" . time() . "\t$user $pass $attempt\n";

		my $script = $answers->[$case];
		my $i = $count{$case}++;
		my $says = $script->[$i < @$script ? $i : -1];

		my $pid = fork();
		die "Unable to fork(): $!\n" unless defined $pid;

		if ($pid == 0) {
			close $server;
			says($s, $says);
			close $s;
			POSIX::_exit(0);
		}

		close $s;
	}
}

sub says {
	my ($s, $says) = @_;

	for my $piece (ref $says ? @$says : $says) {
		if ($piece eq 'open') {
			$s->sysread(my $rest, 1);
			return;
		}
		$s->syswrite($piece);
		select undef, undef, undef, 0.2
			if ref $says || length $says > 1024;
	}
}

sub backend_daemon {
	my ($port, $protocol) = @_;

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
			serve($s, $protocol);
			close $s;
			POSIX::_exit(0);
		}

		close $s;
	}
}

sub serve {
	my ($s, $protocol) = @_;
	my ($user, $in) = ('', 0);

	$s->syswrite(($protocol eq 'imap' ? '* OK ready'
		: $protocol eq 'pop3' ? '+OK ready' : '220 ready') . CRLF);

	while ((my $line = line($s)) ne '') {
		$line =~ s/\r\n$//;
		return if $line eq 'bye';

		my $says = "echo $line";

		if ($protocol eq 'smtp') {
			$says = $line =~ /^XCLIENT/ ? '220 again'
				: $line =~ /^RCPT/ ? '250 done' : '250 fine';

		} elsif (!$in && $protocol eq 'pop3') {
			$says = '+OK';
			if ($line =~ /^USER (.*)/) {
				$user = $1;
			} elsif ($line =~ /^PASS (.*)/) {
				$says = "+OK $user $1";
				$in = 1;
			}

		} elsif (!$in && $line =~ /^(?:a01 LOGIN|([ux]\d+)) \{\d+\}$/) {
			$user = $1 if defined $1;
			$says = '+ go on';

		} elsif (!$in) {
			$says = $line eq 'wrong' ? 'a01 NO' : "a01 OK $user $line";
			$in = 1;
		}

		$s->syswrite($says . CRLF);
	}
}
