#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 rewrite cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format order '$server_name "$request" $status';
    access_log %%TESTDIR%%/order.log order;

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            return 204;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  strict;

        ignore_invalid_headers off;

        location / {
            return 204;
        }
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->plan(13)->run();

my @method = ([':method', 'GET'], [':scheme', 'https']);
my $path = [':path', '/'];
my $host = [':authority', 'localhost'];
my $strict = [':authority', 'strict'];
my $field = ['x-c', '1'];
my $invalid = ['x_c', '1'];

is(status(0, @method, $path, $host, $field), 204, 'in order');
is(status(0, @method, $path, $field, $host), 400, 'before authority');
is(status(0, @method, $host, $field, $path), 400, 'before path');
is(status(0, @method, $path, ['cookie', 'a=b'], $host), 400, 'cookie');
is(status(0, @method, $path, ['host', 'strict'], $strict), 400, 'host');
is(status(0, @method, $path, $strict, $field, $path), 400, 'path again');
is(status(1000, @method, $path, $field, $host), 400, 'frame not complete');
is(status(0, @method, $path, $invalid, $host), 204, 'ignored field');
is(status(0, @method, $strict, $invalid, $path), 204, 'ignored, default');
is(status('sni', @method, $strict, $invalid, $path), 400, 'not ignored, sni');

$t->stop();

is($t->read_file('order.log'), <<'EOF', 'access log');
localhost "GET / HTTP/3.0" 204
localhost "GET / HTTP/3.0" 400
localhost "-" 400
localhost "GET / HTTP/3.0" 400
strict "GET / HTTP/3.0" 400
strict "GET / HTTP/3.0" 400
localhost "GET / HTTP/3.0" 400
localhost "GET / HTTP/3.0" 204
strict "GET / HTTP/3.0" 204
strict "-" 400
EOF

my @lines = map { s/.*\*\d+ //r } grep { /order|no "/ }
	split /\n/, $t->read_file('error.log');
my $order = 'client sent out of order pseudo-headers while reading client '
	. 'request, client: 127.0.0.1, server: ';
my $request = ', request: "GET / HTTP/3.0"';

is_deeply([ grep { /order/ } @lines ], [
	"${order}localhost$request", "${order}localhost$request",
	"${order}strict$request, host: \"strict\"", "${order}strict$request",
	"${order}localhost$request"], 'error log, out of order');

my $none = 'client sent no ":path" header while reading client request, '
	. 'client: 127.0.0.1, server: ';

is_deeply([ grep { !/order/ } @lines ], ["${none}localhost",
	"${none}strict"], 'error log, no path');

sub status {
	my ($more, @fields) = @_;
	my $sni = $more eq 'sni' ? 'strict' : undef;
	$more = 0 if $sni;
	my $s = Test::Nginx::HTTP3->new(undef, sni => $sni);
	my $block = "\x00\x00";
	$block .= Test::Nginx::HTTP3::qpack($s, @$_) foreach @fields;
	my $frame = "\x01"
		. Test::Nginx::HTTP3::build_int(length($block) + $more) . $block;
	$s->raw_write($s->build_stream($frame, sid => 0, start => $more));
	my $frames = $s->read(all => [{ sid => 0, fin => 1 }], wait => 2);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $headers && $headers->{headers}{':status'};
}
