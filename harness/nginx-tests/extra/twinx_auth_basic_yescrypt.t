#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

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

        location / {
            auth_basic            closed;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
        }
    }
}

EOF

my %good = (
	default => '$y$j9T$abcdefghijklmnopqrstu.$7uryFExhLbAhrpK1WytVzeNObCUVaK3VoKccP3fJEIB',
	small => '$y$j75$abcdefgh$uMUXG79B2cFpoAYyDccUnsaH/aGTyBYMlnQidzyag01',
	nosalt => '$y$j75$$2ydGyJY.m3lesWesWhmcrVX27GKM4AqNwOMJADwvhjB',
	parallel => '$y$j95.0$abcdefgh$qPP5b98pSZt2goCaNf9fJAn8YJ/v2oxgHxGxuvjWyd5',
	time => '$y$j75/.$abcdefgh$t/xUEJe/erLZog3kvsrM9GtyvYAwcZWaraUED2VU5W7',
	worm => '$y$/75$abcdefgh$jnijCVbMELG6cyUYTUDSRDfCqfDxH4yKX4iBPAkccZ3',
	scrypt => '$7$46..../....SodiumChloride$nfLaW22izNxzxJQcf4WKNqBs/kek/ob.EmXOVoHAwgB',
);

my $hash = 'uMUXG79B2cFpoAYyDccUnsaH/aGTyBYMlnQidzyag01';
my %bad = (
	cut => '$y$j75$abcdefgh$uMUXG79B2cFpoAYyDccUnsaH/aGTyBYMlnQidzyag0',
	short => '$y$j75$abcdefgh$uMUX',
	nohash => '$y$j75$abcdefgh$',
	setting => '$y$j75$abcdefgh',
	noparams => '$y$',
	badparams => "\$y\$j7\$abcdefgh\$$hash",
	extraparams => "\$y\$j751\$abcdefgh\$$hash",
	badsalt => "\$y\$j75\$abc\$$hash",
	longsalt => '$y$j75$' . 'abcd' x 30 . "\$$hash",
	memory => "\$y\$jg5\$abcdefgh\$$hash",
	most => "\$y\$jxzzzzz\$abcdefgh\$$hash",
);

$t->write_file('htpasswd', join '', map { "$_\n" }
	(map { "$_:$good{$_}" } sort keys %good),
	(map { "$_:$bad{$_}" } sort keys %bad));
$t->write_file('index.html', 'SEE-THIS');

$t->plan(2 * keys(%good) + keys(%bad) + 1);
$t->run();

###############################################################################

for my $user (sort keys %good) {
	like(get($user, 'secret'), qr!^HTTP/1.1 200 !, "$user right password");
	like(get($user, 'wrong'), qr!^HTTP/1.1 401 !, "$user wrong password");
}

for my $user (sort keys %bad) {
	like(get($user, 'secret'), qr!^HTTP/1.1 401 !, "$user refused");
}

like(get('small', 'secret'), qr!^HTTP/1.1 200 !, 'still serves');

###############################################################################

sub get {
	my ($user, $password) = @_;
	my $auth = encode_base64("$user:$password", '');
	return http(<<"EOF");
GET / HTTP/1.0
Host: localhost
Authorization: Basic $auth

EOF
}

###############################################################################
