#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @valid = ([ 5, 'value' ], [ 0, '' ],
	[ '9223372036854775800', 'value' . CRLF . 'END' . CRLF ]);
my @invalid = qw/9223372036854775801 9223372036854775807 9223372036854775808
	18446744073709551608 18446744073709551615 99999999999999999999 5x/;

my $t = Test::Nginx->new()->has(qw/http memcached rewrite/)
	->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            set $memcached_key $uri;
            memcached_pass 127.0.0.1:8081;
        }
    }
}

END

$t->run_daemon(\&memcached_fake_daemon, port(8081));
$t->plan(@valid * 3 + @invalid * 2)->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

for my $row (@valid) {
	my ($length, $body) = @$row;
	my $r = http_get("/$length") || '';
	like($r, qr/^HTTP\/1\.1 200 /, "length $length, status");
	like($r, qr/^Content-Length: $length\x0d$/m, "length $length, header");
	is(http_content($r), $body, "length $length, body");
}

for my $length (@invalid) {
	like(http_get("/$length") || '', qr/^HTTP\/1\.1 502 /,
		"length $length, status");
	is(logged($t, $length), 1, "length $length, error log");
}

sub logged {
	my ($t, $length) = @_;
	my $line = "memcached sent invalid length in response "
		. "\"VALUE /$length 0 $length\" for key \"/$length\"";
	return scalar grep { /\[error\]/ && /\Q$line\E/ }
		split /\n/, $t->read_file('error.log');
}

sub memcached_fake_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $l = <$client>;
		if (defined $l && $l =~ /^get (\/(\S+))\x0d\x0a/) {
			my ($key, $length) = ($1, $2);
			print $client "VALUE $key 0 $length" . CRLF
				. ($length eq '0' ? '' : 'value') . CRLF . 'END' . CRLF;
		}

		close $client;
	}
}
