#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Socket qw/ CRLF /;
use Time::HiRes qw/ time sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp http rewrite/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/;
    error_log  %%TESTDIR%%/mail.log info;
    timeout    2s;

    server {
        listen    127.0.0.1:8143;
        protocol  imap;
    }

    server {
        listen    127.0.0.1:8110;
        protocol  pop3;
    }

    server {
        listen    127.0.0.1:8025;
        protocol  smtp;
    }

    server {
        listen               127.0.0.1:8026;
        protocol             smtp;
        smtp_greeting_delay  1s;
    }

    server {
        listen    127.0.0.1:8111 proxy_protocol;
        protocol  pop3;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header Auth-Status denied;
        add_header Auth-Wait 1;
        return 204;
    }
}

EOF

my %port = (imap => 8143, pop3 => 8110, smtp => 8025);
my %noop = (imap => 'a1 NOOP', pop3 => 'NOOP', smtp => 'NOOP');
my %login = (imap => 'a2 LOGIN user pass',
	pop3 => 'USER user' . CRLF . 'PASS pass',
	smtp => 'AUTH PLAIN AHVzZXIAcGFzcw==');

my @cases;

for my $p ('imap', 'pop3', 'smtp') {
	push @cases, { name => "$p, commands", port => $port{$p}, takes => 2,
		says => ['', ($noop{$p} . CRLF) x 10] };
	push @cases, { name => "$p, bytes", port => $port{$p}, takes => 2,
		says => ['', ('x') x 10] };
	push @cases, { name => "$p, failed login", port => $port{$p}, takes => 4,
		says => ['', $noop{$p} . CRLF, $login{$p} . CRLF, '', '',
			($noop{$p} . CRLF) x 6], got => qr/denied/ };
}

push @cases, { name => 'smtp, greeting delay', port => 8026, takes => 3,
	says => ['', '', '', ('NOOP' . CRLF) x 8], got => qr/^220 / };
push @cases, { name => 'PROXY protocol', port => 8111, takes => 2,
	says => [], got => qr/^$/ };

$t->run()->plan(2 * @cases + 2);

my $start = time();

for my $case (@cases) {
	$case->{s} = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($case->{port}))
		or die "Can't connect: $!\n";
	$case->{s}->blocking(0);
	$case->{got} ||= qr/./;
	$case->{read} = '';
}

for my $tick (0 .. 110) {
	for my $case (grep { !$_->{took} } @cases) {
		my $say = $tick % 10 ? undef : $case->{says}[$tick / 10];
		$case->{s}->syswrite($say) if defined $say && length $say;

		my $n = $case->{s}->sysread($case->{read}, 4096, length $case->{read});
		$case->{took} = time() - $start
			if defined $n ? !$n : !$!{EAGAIN};
	}
	last unless grep { !$_->{took} } @cases;

	my $left = $start + ($tick + 1) * 0.05 - time();
	sleep($left) if $left > 0;
}

for my $case (@cases) {
	my $took = $case->{took} || 'forever';
	ok($took ne 'forever' && $took > $case->{takes} - 0.1
		&& $took < $case->{takes} + 0.45, "$case->{name}, closed")
		or diag("took $took");
	like($case->{read}, $case->{got}, "$case->{name}, answer");
}

my $log = $t->read_file('mail.log');
my $timed = 'client timed out \(110: Connection timed out\) while ';

is(() = $log =~ /\[info\] .*\*\d+ ${timed}in auth state, client: 127.0.0.1, server: /g,
	@cases - 1, 'log');
like($log, qr/\[info\] .*\*\d+ ${timed}reading PROXY protocol, client: 127.0.0.1, server: /,
	'log of PROXY protocol');
