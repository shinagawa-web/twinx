#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use IO::Select;
use IO::Socket::INET;
use MIME::Base64;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http auth_basic/);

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

        auth_basic  closed;

        location / {
            auth_basic_user_file  %%TESTDIR%%/one;
        }

        location /two/ {
            alias  %%TESTDIR%%/;
            auth_basic_user_file  %%TESTDIR%%/two;
        }
    }
}

EOF

my %stored = (
	first => '$apr1$salt$sFLnuXUcC.WXfC8bl1QmB0',
	second => '$apr1$salt$no8oywA1CrnF2iMOSgZqe0',
);

$t->write_file('index.html', 'SEE-THIS');
$t->write_file('one', '');
$t->write_file('two', "user:$stored{second}\n");
$t->run()->plan(24);

###############################################################################

for my $kept (0, 1) {
	my $s = $kept ? client() : undef;
	my $how = $kept ? 'kept connection' : 'new connections';

	users($t, "user:$stored{first}\nother:$stored{second}\n");

	is(get($s, '/', 'user', 'first'), 200, "right password, $how");
	is(get($s, '/', 'user', 'first'), 200, "right password again, $how");
	is(get($s, '/', 'user', 'second'), 401, "wrong password, $how");
	is(get($s, '/', 'other', 'first'), 401, "password of another user, $how");

	is(get($s, '/two/', 'user', 'first'), 401, "password of first file, $how");
	is(get($s, '/two/', 'user', 'second'), 200, "second file, $how");
	is(get($s, '/', 'user', 'second'), 401, "password of second file, $how");

	users($t, "user:$stored{second}\n");

	is(get($s, '/', 'user', 'first'), 401, "old password, $how");
	is(get($s, '/', 'user', 'second'), 200, "new password, $how");

	users($t, "other:$stored{second}\n");

	is(get($s, '/', 'user', 'second'), 401, "removed user, $how");
	is(get($s, '/', 'other', 'second'), 200, "user left in file, $how");

	is(get($s, '/two/', 'user', 'second'), 200,
		"removed from first file only, $how");
}

###############################################################################

sub users {
	my ($t, $text) = @_;
	$t->write_file('one.new', $text);
	rename($t->testdir() . '/one.new', $t->testdir() . '/one')
		or die "rename: $!";
}

sub client {
	return IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080),
	) || die "connect: $!";
}

sub get {
	my ($s, $uri, $user, $password) = @_;
	my $auth = encode_base64("$user:$password", '');
	my $connection = $s ? 'keep-alive' : 'close';
	$s ||= client();

	local $SIG{PIPE} = 'IGNORE';
	$s->syswrite(<<"EOF");
GET ${uri}index.html HTTP/1.1
Host: localhost
Connection: $connection
Authorization: Basic $auth

EOF

	my $answer = '';
	while (IO::Select->new($s)->can_read(8)) {
		$s->sysread($answer, 65536, length($answer)) or last;
		my ($length) = $answer =~ /^Content-Length: (\d+)\r$/mi or next;
		last if $answer =~ /\r\n\r\n.{$length}/s;
	}

	return $answer =~ m!^HTTP/1.1 (\d+) ! ? $1 : 'no answer';
}

###############################################################################
