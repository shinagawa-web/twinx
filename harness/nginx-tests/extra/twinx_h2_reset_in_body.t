#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy rewrite/)->plan(8);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format body '$uri|$status|$body_bytes_sent|$upstream_status|';
    log_format length '$uri|$request_length|';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        http2 on;

        access_log %%TESTDIR%%/body.log body;
        access_log %%TESTDIR%%/length.log length;

        client_body_buffer_size 1k;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /page {
            error_page 400 =200 /answer;
            proxy_pass http://127.0.0.1:8081;
        }

        location /late {
            client_body_timeout 1s;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log off;

        location / {
            return 200 whole;
        }
    }
}

EOF

$t->run();

my $s = Test::Nginx::HTTP2->new();

reset_in_body($s, '/length', 'x' x 5, 10);
reset_in_body($s, '/none', 'x' x 5);
reset_in_body($s, '/file', 'x' x 5000, 10000);
reset_in_body($s, '/page', 'x' x 5, 10);

my $sid = post($s, '/late', 'x' x 5, 10);
$s->read(all => [{ sid => $sid, type => 'RST_STREAM' }], wait => 3);

$sid = post($s, '/whole', 'x' x 5, 10);
$s->h2_body('x' x 5);
my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
is($frame->{headers}->{':status'}, 200, 'connection goes on');

undef $s;
$t->stop();

my $log = $t->read_file('body.log');

is(line($log, '/length'), '499|0|-|', 'reset with a declared length');
is(line($log, '/none'), '499|0|-|', 'reset without a declared length');
is(line($log, '/file'), '499|0|-|', 'reset with the body in a file');
is(line($log, '/page'), '499|0|-|', 'reset with an error page');
is(line($t->read_file('length.log'), '/file'), '5048|',
	'length of a reset request');
is(line($log, '/late'), '408|0|-|', 'body timeout');
is(line($log, '/whole'), '200|5|200|', 'whole body');

sub post {
	my ($s, $path, $body, $length) = @_;

	my @length = defined $length
		? { name => 'content-length', value => $length, mode => 2 } : ();

	my $sid = $s->new_stream({ body_more => 1, headers => [
		{ name => ':method', value => 'POST', mode => 0 },
		{ name => ':scheme', value => 'http', mode => 0 },
		{ name => ':path', value => $path, mode => 2 },
		{ name => ':authority', value => 'localhost', mode => 1 },
		@length ] });
	$s->h2_body($body, { body_more => 1 });

	return $sid;
}

sub reset_in_body {
	my ($s, $path, $body, $length) = @_;

	my $sid = post($s, $path, $body, $length);
	select undef, undef, undef, 0.2;
	$s->h2_rst($sid, 8);
	$s->h2_ping('SEE-THIS');
	$s->read(all => [{ type => 'PING' }]);
}

sub line {
	my ($log, $path) = @_;
	return join ' ', $log =~ m!^\Q$path\E\|(.*)$!mg;
}
