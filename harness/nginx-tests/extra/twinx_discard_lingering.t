#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use Socket qw/ CRLF /;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http access/)->plan(10);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    lingering_timeout  1s;
    lingering_time     4s;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            deny  all;
        }
    }
}

EOC

$t->run();

my $chunked = 'Transfer-Encoding: chunked' . CRLF . CRLF . '64' . CRLF . '01';
my $length = 'Content-Length: 100' . CRLF . CRLF . '01';

my %c = (
	'chunked, silent' => post($chunked),
	'chunked, slow' => post($chunked),
	'length, silent' => post($length),
	'length, slow' => post($length),
);

follow(\%c);

foreach my $name ('chunked', 'length') {
	my ($silent, $slow) = @c{"$name, silent", "$name, slow"};

	like($silent->{got}, qr/^HTTP\S+ 403 /, "$name - silent refused");
	cmp_ok($silent->{took}, '>', 0.7, "$name - silent waited for");
	cmp_ok($silent->{took}, '<', 2.5, "$name - silent lingering_timeout");
	cmp_ok($slow->{took}, '>', 2.7, "$name - slow outlives the timeout");
	cmp_ok($slow->{took}, '<', 5.9, "$name - slow lingering_time");
}

sub post {
	my ($rest) = @_;
	my $s = http('POST / HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
		. $rest, start => 1);
	return { s => $s, got => '', took => 99, start => time() };
}

sub follow {
	my ($c) = @_;
	my %open = %$c;
	my $start = time();
	my $next = $start + 0.5;

	local $SIG{PIPE} = 'IGNORE';

	while (%open && time() < $start + 7) {
		foreach my $name (keys %open) {
			my $o = $open{$name};
			next unless IO::Select->new($o->{s})->can_read(0.01);
			next if $o->{s}->sysread($o->{got}, 4096,
				length $o->{got});
			$o->{took} = time() - $o->{start};
			delete $open{$name};
		}

		next if time() < $next;
		$next += 0.5;
		$open{$_}->{s}->syswrite('x') for grep { /slow/ } keys %open;
	}
}
