#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi proxy/);

my $error = '[an error occurred while processing the directive]';

my %files = (
	'fits.html' => '<!--# set var="v" value="abcd" -->[<!--# echo var="v" -->]',
	'long.html' => '<!--# set var="v" value="abcdef" -->[<!--# echo var="v" -->]',
	'large.html' => '<!--# set var="x" value="y" -->'
		. join('', map { sprintf "%06d <!--# echo var=\"x\" -->\n", $_ }
			1 .. 20000),
);

my $expanded = join('', map { sprintf "%06d y\n", $_ } 1 .. 20000);

my $proxy = 'proxy_pass http://127.0.0.1:8080/raw/; proxy_buffers 4 1k;'
	. ' proxy_buffer_size 1k; proxy_max_temp_file_size 0;';

my @rows = (
	[ 'defaults', '',
		'fits.html' => '[abcd]', 'long.html' => '[abcdef]' ],
	[ 'ssi_value_length', 'ssi_value_length 4;',
		'fits.html' => '[abcd]', 'long.html' => "$error\[(none)]" ],
	[ 'ssi_value_length', 'ssi_value_length 6;',
		'long.html' => '[abcdef]' ],
	[ 'ssi_min_file_chunk', 'sendfile on; ssi_min_file_chunk 1;',
		'large.html' => $expanded ],
	[ 'ssi_min_file_chunk', 'sendfile on; ssi_min_file_chunk 1m;',
		'large.html' => $expanded ],
	[ 'ssi_min_file_chunk', "ssi_min_file_chunk 1; $proxy",
		'large.html' => $expanded ],
	[ 'ssi_ignore_recycled_buffers', 'ssi_ignore_recycled_buffers on;',
		'large.html' => $expanded ],
	[ 'ssi_ignore_recycled_buffers', "ssi_ignore_recycled_buffers on; $proxy",
		'large.html' => undef ],
	[ 'ssi_ignore_recycled_buffers', "ssi_ignore_recycled_buffers off; $proxy",
		'large.html' => $expanded ],
);

my $locations = '';
my $cases = 0;
for my $n (0 .. $#rows) {
	my ($name, $conf, @files) = @{$rows[$n]};
	$locations .= "        location /$n/ { ssi on; $conf }\n";
	$cases += @files / 2;
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;
worker_shutdown_timeout 1s;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    types {
        text/html  html;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

        location /raw/ {
            alias %%TESTDIR%%/;
        }

$locations    }
}

END

my $d = $t->testdir();

for my $f (keys %files) {
	$t->write_file($f, $files{$f});
}
for my $n (0 .. $#rows) {
	mkdir("$d/$n");
	$t->write_file("$n/$_", $files{$_}) for keys %files;
}

$t->plan($cases)->run();

for my $n (0 .. $#rows) {
	my ($name, $conf, @files) = @{$rows[$n]};
	while (my ($file, $body) = splice(@files, 0, 2)) {
		my $what = "$name, $conf $file";
		$what = substr($what, 0, 72) . '...' if length $what > 72;
		if (!defined $body) {
			is(get_for("/$n/$file", 3), 'open, 0 bytes', $what);
			next;
		}
		my $r = http_get("/$n/$file");
		$r = '' unless defined $r;
		my ($status) = $r =~ /^HTTP\/1\.\d (\d+)/;
		my ($got) = $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
		$status = '' unless defined $status;
		$got = '' unless defined $got;
		ok($status eq '200' && $got eq $body, $what)
			or diag("status $status, body "
				. (length $got > 200 ? length($got) . ' bytes' : $got));
	}
}

sub get_for {
	my ($uri, $seconds) = @_;
	my $s = http("GET $uri HTTP/1.0" . CRLF . CRLF, start => 1)
		or return 'no connection';
	my ($state, $bytes, $end) = ('open', 0, time() + $seconds);
	my $sel = IO::Select->new($s);
	while ((my $left = $end - time()) > 0) {
		last unless $sel->can_read($left);
		my $n = $s->sysread(my $buf, 65536);
		if (!$n) {
			$state = defined $n ? 'closed' : 'reset';
			last;
		}
		$bytes += $n;
	}
	return "$state, $bytes bytes";
}
