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

my $t = Test::Nginx->new()->has(qw/http http_v3 addition sub gzip cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    log_format sizes "$uri:$request_method:$status:$body_bytes_sent";
    access_log %%TESTDIR%%/sizes.log sizes;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
        }

        location /short {
            error_log %%TESTDIR%%/short.log;
        }

        location /slow/ {
            alias %%TESTDIR%%/;
            limit_rate 60k;
        }

        location /added/ {
            alias %%TESTDIR%%/;
            add_before_body /small;
            addition_types *;
        }

        location /changed/ {
            alias %%TESTDIR%%/;
            sub_filter first FIRST;
            sub_filter_types *;
        }

        location /packed/ {
            alias %%TESTDIR%%/;
            gzip on;
            gzip_types *;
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

my $large = join '', 'first', map { sprintf '%09d,', $_ } 1 .. 30000;
my $size = length $large;
$t->write_file('large', $large);
$t->write_file('small', 'small');
$t->write_file('empty', '');
$t->write_file('short', $large);

$t->plan(21)->run();

my ($code, $body) = get('/large');
is($code, 200, 'large - status');
ok($body eq $large, 'large - body');
is((get('/small'))[1], 'small', 'small - body');
is(join(':', get('/empty')), '200::0', 'empty');

($code, $body, my $length) = get('/large', method => 'HEAD');
is("$code:$length:$body", "200:$size:", 'head');

($code, $body) = get('/large', range => 'bytes=40000-199999');
is($code, 206, 'range - status');
ok($body eq substr($large, 40000, 160000), 'range - body');
($code, $body) = get('/large', range => 'bytes=0-9,100000-100009');
like($body, qr/first00000\r\n.*\Q@{[substr($large, 100000, 10)]}\E\r\n/s,
	'ranges');

ok((get('/added/large'))[1] eq "small$large", 'add_before_body');
ok((get('/changed/large'))[1] eq 'FIRST' . substr($large, 5), 'sub_filter');
($code, $body) = get('/packed/large', 'accept-encoding' => 'gzip');
like($body, qr/^\x1f\x8b/, 'gzip');
ok((get('/slow/small'))[1] eq 'small', 'limit_rate');

my $s = Test::Nginx::HTTP3->new(undef, opts => { 5 => 1024 });
my $sid = $s->new_stream({ path => '/short' });
$s->read(all => [{ sid => $sid, length => 1024 }], wait => 1);
truncate("$d/short", 200000) or die "Can't truncate: $!\n";
$s->h3_max_data(1048576, $sid);
my $frames = $s->read(all => [{ type => 'RESET_STREAM' }]);
my ($reset) = grep { $_->{type} eq 'RESET_STREAM' } @$frames;
is($reset && $reset->{code}, 0x102, 'file got shorter - reset');

$s = Test::Nginx::HTTP3->new(undef, opts => { 5 => 1024 });
$sid = $s->new_stream({ path => '/large' });
$s->read(all => [{ sid => $sid, length => 1024 }], wait => 1);
$s->stop_sending($sid, 0x10c);
$frames = $s->read(all => [{ type => 'RESET_STREAM' }]);
ok((grep { $_->{type} eq 'RESET_STREAM' } @$frames), 'client stops - reset');

$t->stop();

my $log = $t->read_file('sizes.log');
like($log, qr!^/large:GET:200:$size$!m, 'log - whole file');
like($log, qr!^/empty:GET:200:0$!m, 'log - empty file');
like($log, qr!^/large:HEAD:200:0$!m, 'log - head');
like($log, qr!^/large:GET:206:160000$!m, 'log - range');
my ($cut) = $log =~ m!^/short:GET:200:(\d+)$!m;
ok($cut && $cut <= 200000, 'log - file got shorter');
like($t->read_file('short.log'),
	qr/\[alert\].*(?:pread\(\) read only|truncated).*GET \/short/,
	'log - short read');
is(() = $log =~ m!^/large:GET:200:!mg, 2, 'log - reset');

sub get {
	my ($path, %h) = @_;
	my $method = delete $h{method} || 'GET';
	my $s = Test::Nginx::HTTP3->new(undef, opts => { 5 => 1048576 });
	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => $method },
		{ name => ':scheme', value => 'https' },
		{ name => ':path', value => $path },
		{ name => ':authority', value => 'localhost' },
		map { { name => $_, value => $h{$_} } } keys %h ]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my $body = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
	return ($headers->{headers}{':status'}, $body,
		$headers->{headers}{'content-length'});
}
