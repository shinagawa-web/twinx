#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Digest::MD5 qw/ md5 md5_hex /;
use MIME::Base64 qw/ encode_base64 /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite secure_link/);

$t->write_file_expand('nginx.conf', <<"EOC");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /p/ {
            secure_link_secret word;
            return 200 "link:\$secure_link";
        }

        location /s/ {
            secure_link_secret w\xf4\x8f\xbf\xbfrd;
            return 200 "link:\$secure_link";
        }

        location /m/ {
            secure_link \$arg_md5;
            secure_link_md5 "\$uri w\xf4\x8f\xbf\xbfrd";
            return 200 "link:\$secure_link";
        }
    }
}

EOC

my @links = ("abc", "caf\xc3\xa9", "caf\xe9", "a\xffb?c=\xfe", "\xf4\x8f\xbf\xbf");

$t->run()->plan(3 * @links + 6);

for my $link (@links) {
	is(old('/p/', $link, "${link}word"), "link:$link", 'link ' . shown($link));
	is(old('/s/', $link, "${link}w\xf4\x8f\xbf\xbfrd"), "link:$link",
		'secret with bytes, link ' . shown($link));
	is(old('/p/', $link, "${link}other"), 'link:',
		'wrong hash, link ' . shown($link));
}

is(old('/p/', 'a%FFb', 'a%FFbword'), 'link:a%FFb', 'escaped, hash as sent');
is(old('/p/', 'a%FFb', "a\xffbword"), 'link:', 'escaped, hash of the byte');

is(new("/m/a\xffb", "/m/a\xffb w\xf4\x8f\xbf\xbfrd"), 'link:1', 'md5, raw byte');
is(new('/m/a%FFb', "/m/a\xffb w\xf4\x8f\xbf\xbfrd"), 'link:1', 'md5, escaped');
is(new('/m/a%FFb', "/m/a%FFb w\xf4\x8f\xbf\xbfrd"), 'link:', 'md5, hash as sent');
is(new('/m/abc', "/m/abc w\xf4\x8f\xbf\xbfrd"), 'link:1', 'md5, secret with bytes');

sub old {
	my ($prefix, $link, $hashed) = @_;
	return body($prefix . md5_hex($hashed) . "/$link");
}

sub new {
	my ($uri, $hashed) = @_;
	my $hash = encode_base64(md5($hashed), '');
	$hash =~ tr!+/!-_!;
	return body("$uri?md5=$hash");
}

sub body {
	my ($uri) = @_;
	my $r = http("GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n") // '';
	return $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s ? $1 : $r;
}

sub shown {
	return join '', map { /[ -~]/ ? $_ : sprintf '\\x%02x', ord } split //, shift;
}
