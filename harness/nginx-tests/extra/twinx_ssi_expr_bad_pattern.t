#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(9);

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
        ssi          on;
    }
}

EOF

my $error = '[an error occurred while processing the directive]';

$t->run();

is(page($t, 'end', '<!--# if expr="$arg_x = /a(/" -->Y<!--# endif -->'),
	"${error}Y$error", 'pattern ends early');
is(page($t, 'middle', '<!--# if expr="$arg_x != /$arg_x)b/" -->Y<!--# endif -->'),
	"${error}Y$error", 'fault inside the pattern');
is(page($t, 'good', '<!--# if expr="$arg_x = /(x)/" -->Y<!--# endif -->'),
	'Y', 'good pattern');
is(page($t, 'outer', '<!--# include virtual="/end.html?x=x" -->'),
	"${error}Y$error", 'pattern in a subrequest');

$t->stop();

my $log = $t->read_file('error.log');
my $end = qr/pcre2?_compile\(\) failed: [^"]+ in "a\("/;
my $context = qr/ while sending response to client, client: 127\.0\.0\.1, server: localhost, request: /;

like($log, qr!\[error\] \d+#\d+: \*\d+ $end$context"GET /end\.html\?x=x HTTP/1\.0", host: "localhost"$!m,
	'logged');
like($log, qr!\[error\] \d+#\d+: \*\d+ pcre2?_compile\(\) failed: [^"]+ in "x\)b" at "\)b"$context"GET /middle!,
	'logged with the place');
like($log, qr!$end$context"GET /outer\.html\?x=x HTTP/1\.0", subrequest: "/end\.html", host: "localhost"$!m,
	'logged with the subrequest');
is(() = $log =~ /_compile\(\) failed/g, 3, 'once for each');
unlike($log, qr/invalid expression/, 'nothing else logged');

sub page {
	my ($t, $name, $text) = @_;
	$t->write_file("$name.html", $text);
	return http_get("/$name.html?x=x") =~ /\x0d\x0a\x0d\x0a(.*)\z/s
		? $1 : undef;
}
