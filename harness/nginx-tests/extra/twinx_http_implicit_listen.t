#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::INET;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(3);

my ($implicit, $other) = $< == 0 ? (80, 8000) : (8000, 80);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        return 200 "implicit";
    }
}

END

$t->run();

like(get($implicit), qr/^HTTP\/1\.1 200 .*implicit$/s, "server without listen answers on port $implicit");
is(get($other), undef, "nothing listens on port $other");
like(get($implicit, '127.0.0.2'), qr/implicit$/, 'the implicit listen is on all addresses');

sub get {
	my ($port, $addr) = @_;
	my $s = IO::Socket::INET->new(Proto => 'tcp', PeerAddr => ($addr // '127.0.0.1') . ":$port", Timeout => 3)
		or return undef;
	print $s "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
	local $/;
	my $r = <$s>;
	close $s;
	return $r;
}
