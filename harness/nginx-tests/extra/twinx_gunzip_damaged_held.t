#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Compress::Gzip; };
plan(skip_all => 'IO::Compress::Gzip not installed') if $@;

my $t = Test::Nginx->new()->has(qw/http gunzip sub ssi addition proxy/);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    default_type text/html;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        gunzip on;

        location /stream/ {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /sub/ {
            proxy_pass http://127.0.0.1:8081/;
            sub_filter zzz yyy;
        }

        location /ssi/ {
            proxy_pass http://127.0.0.1:8081/;
            ssi on;
        }

        location /add/ {
            proxy_pass http://127.0.0.1:8081/;
            add_after_body /tail.html;
        }

        location /inc/ {
            ssi on;
        }

        location /tail.html { }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            add_header Content-Encoding gzip;
        }
    }
}

END

my $text = join '', map { sprintf "line %04d %d\n", $_, $_ * 7919 % 10007 }
	1 .. 500;
IO::Compress::Gzip::gzip(\$text => \my $gz);

my %body = map { $_ => $gz } qw/good changed crc/;
substr($body{changed}, length($gz) / 2, 1) ^= "\x55";
substr($body{crc}, -8, 1) ^= "\x55";
$body{plain} = 'this is not gzip';
$body{short} = substr($gz, 0, length($gz) / 2);

mkdir $t->testdir() . '/inc';
for my $name (keys %body) {
	$t->write_file($name, $body{$name});
	$t->write_file("inc/$name",
		"[<!--# include virtual=\"/stream/$name\" -->]");
}
$t->write_file('tail.html', 'TAIL');

$t->run()->plan(45);

for my $path (qw/stream sub ssi add inc/) {
	like(get("/$path/good"), qr/line 0500 .*\r\n0\r\n\r\n$/s, "$path good");

	for my $name (qw/changed crc plain short/) {
		my $from = length $t->read_file('error.log');
		unlike(get("/$path/$name"), qr/\r\n0\r\n\r\n$/, "$path $name");
		is(logged($t, $from), $name eq 'short'
			? 'inflate() returned -5 on response end'
			: 'inflate() failed: 0, -3', "$path $name logged");
	}
}

sub get {
	my ($uri) = @_;
	return http("GET $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n") // '';
}

sub logged {
	my ($t, $from) = @_;
	my $lines = '';
	for (1 .. 30) {
		my $log = substr($t->read_file('error.log'), $from);
		$lines = join '|', $log =~ /(inflate\(\) (?:failed: \d+, -\d+|returned -\d+ on response end))/g;
		last if $lines;
		select undef, undef, undef, 0.1;
	}
	return $lines;
}
