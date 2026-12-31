#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy ssi addition/);

$t->write_file_expand('nginx.conf', <<'CONF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_http_version 1.1;

        location /before/ {
            ssi on;
            add_before_body /plain;
            proxy_pass http://127.0.0.1:8081;
        }

        location /after/ {
            ssi on;
            add_after_body /plain;
            proxy_pass http://127.0.0.1:8081;
        }

        location /both/ {
            ssi on;
            add_before_body /commands;
            add_after_body /plain;
            proxy_pass http://127.0.0.1:8081;
        }

        location /file/ {
            ssi on;
            add_before_body /plain;
            add_after_body /commands;
            alias %%TESTDIR%%/;
        }

        location /plain {
            default_type text/html;
            return 200 '[<!--#echo var="uri" -->]';
        }

        location /commands {
            ssi on;
            default_type text/html;
            return 200 '(<!--#echo var="uri" -->)';
        }
    }
}

CONF

my $command = '<!--#echo var="uri" -->';
my $long = join '', map { "$_,0123456789" } 10001 .. 20000;
my $plain = "[$command]";

$t->write_file('t.html', "$command$long${command}last");
$t->run_daemon(\&http_daemon, port(8081), $t->testdir(), $command, $long);
$t->plan(26)->run()->waitforsocket('127.0.0.1:' . port(8081));

for (['/before/', $plain, ''], ['/after/', '', $plain],
	['/both/', '(/commands)', $plain])
{
	my ($location, $before, $after) = @$_;

	for my $version ('1.1', '1.0') {
		my $uri = "$location$version";
		my ($head, $during, $body, $ended) = get($t, $uri, $version);

		unlike($head, qr/^Content-Length/mi, "$uri no length");
		like($during, qr/^\Q$before$uri\E1/, "$uri start before the rest");
		ok($body eq "$before$uri$long${uri}last$after", "$uri body");
		is($ended, $version eq '1.1' ? 1 : 0, "$uri last chunk");
	}
}

my ($head, undef, $body) = get($t, '/file/t.html', '1.1');

ok($body eq "$plain/file/t.html$long/file/t.html" . 'last(/commands)',
	'file body');
unlike($head, qr/^Content-Length/mi, 'file, no length');

sub get {
	my ($t, $uri, $version) = @_;

	my $s = http("GET $uri HTTP/$version" . CRLF . "Host: localhost" . CRLF
		. "Connection: close" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $during) = ('', '');
	while ($sel->can_read(3)) {
		$s->sysread($buf, 65536, length $buf) or last;
		($during) = content($buf, $version);
		last if $during =~ /\Q$uri\E1/;
	}

	$t->write_file('seen' . ($uri =~ s!/!_!gr), '');

	while ($sel->can_read(8)) {
		$s->sysread($buf, 65536, length $buf) or last;
	}

	return ((split /\x0d\x0a\x0d\x0a/, $buf, 2)[0], $during,
		content($buf, $version));
}

sub content {
	my ($buf, $version) = @_;

	my (undef, $data) = split /\x0d\x0a\x0d\x0a/, $buf, 2;
	return (defined $data ? $data : '', 0) if $version eq '1.0';

	my $body = '';

	while (defined $data && $data =~ /\G([0-9a-f]+)\x0d\x0a/gc) {
		my ($n, $at) = (hex $1, pos $data);
		return ($body, 1) unless $n;
		$body .= substr($data, $at, $n);
		last if $at + $n + 2 > length $data;
		pos($data) = $at + $n + 2;
	}

	return ($body, 0);
}

sub http_daemon {
	my ($port, $dir, $command, $long) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $uri = '';
		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			last if /^\x0d?\x0a?$/;
		}

		next unless $uri;

		my $first = "$command$long";
		my $last = "${command}last";

		print $client "HTTP/1.1 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF
			. "Content-Length: " . length($first . $last) . CRLF
			. "Connection: close" . CRLF . CRLF
			. $first;

		my $seen = "$dir/seen" . ($uri =~ s!/!_!gr);
		for (1 .. 1000) {
			last if -e $seen;
			select undef, undef, undef, 0.01;
		}

		print $client $last;
		close $client;
	}
}
