#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

$ENV{TZ} = 'XST-3';

my $t = Test::Nginx->new()->has(qw/http ssi rewrite map/)->plan(18);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  vars  "$uri:$v:$n";

    map $uri $kept {
        default  $uri;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location ~ ^/(p)/ {
            ssi          on;
            set          $v  a;
            add_header   X-V  $v;
            add_trailer  X-T  "$1:$v";
            access_log   %%TESTDIR%%/vars.log  vars;
        }

        location ~ ^/s/(?<n>\w+)$ {
            log_subrequest  on;
            access_log      %%TESTDIR%%/vars.log  vars;
            set             $v  "$v$n";
            return          200  "[$v]";
        }

        location ~ ^/empty/(?<n>\w+)$ {
            ssi     on;
            set     $v  $n;
            return  404;
        }

        location /kept {
            return  200  "[$kept]";
        }

        location /nest/ {
            ssi  on;
            set  $v  "${v}n";
        }
    }
}

EOC

my %pages = (
	plain => '<!--#include virtual="/s/b" -->V',
	wait => '<!--#include virtual="/s/b" wait="yes" -->V',
	no => '<!--#include virtual="/s/b" wait="no" -->V',
	case => '<!--#include virtual="/s/b" wait="NO" -->V',
	two => '<!--#include virtual="/s/b" --><!--#include virtual="/s/c" -->V',
	last => '<!--#include virtual="/s/b" -->V'
		. '<!--#include virtual="/s/c" wait="yes" -->V',
	set => '<!--#include virtual="/s/b" set="x" -->V'
		. '<!--#echo var="x" -->',
	stub => '<!--#block name="one" -->V<!--#endblock -->'
		. '<!--#include virtual="/empty/e" stub="one" -->V',
	map => '<!--#include virtual="/kept" wait="yes" --><!--#echo var="kept" -->',
	date => '<!--#config timefmt="%z %Z" --><!--#echo var="date_local" -->'
		. '<!--#config timefmt="|%%|%z" --><!--#echo var="date_local" -->'
		. '<!--#echo var="date_gmt" -->',
	deep => '<!--#include virtual="/nest/wait.html" -->'
		. '<!--#include virtual="/s/c" -->V',
	nested => '<!--#include virtual="/nest/in.html" -->'
		. '<!--#include virtual="/s/c" -->V',
);

mkdir($t->testdir() . '/p');
mkdir($t->testdir() . '/nest');

my $echo = '(<!--#echo var="v" -->:<!--#echo var="n" default="" -->)';

for my $name (keys %pages) {
	$t->write_file("p/$name.html", $pages{$name} =~ s/V/$echo/gr);
}

$t->write_file('nest/in.html', '<!--#include virtual="/s/i" -->' . $echo);
$t->write_file('nest/wait.html',
	'<!--#include virtual="/s/i" wait="yes" -->' . $echo);
$t->run();

is(body('plain'), '[ab](a:)', 'echo after include');
is(body('wait'), '[ab](ab:b)', 'echo after include with wait');
is(body('no'), '[ab](a:)', 'echo after include with wait="no"');
is(body('case'), '[ab](a:)', 'echo after include with wait="NO"');
is(body('two'), '[ab][abc](a:)', 'two includes');
is(body('last'), '[ab](a:)[abc](abc:c)', 'two includes, last with wait');
is(body('set'), '(ab:b)[ab]', 'include with set');
is(body('stub'), '(e:e)(a:)', 'include with stub');
is(body('map'), '[/kept]/kept', 'map');
is(body('date'), '+0300 XST|%|+0300|%|+0000', 'date_local with timefmt');
is(body('nested'), '[anci](an:)[anc](a:)', 'nested include');
is(body('deep'), '[anci](anci:i)[anc](a:)', 'nested include with wait');
like(http_get('/p/wait.html'), qr/^X-V: a\x0d$/m, 'header');

like(http(<<EOF), qr/^X-T: p:a\x0d$/m, 'trailer');
GET /p/plain.html HTTP/1.1
Host: localhost
Connection: close

EOF

$t->stop();

my $log = $t->read_file('vars.log');

like($log, qr!^/p/plain.html:ab:b$!m, 'log');
like($log, qr!^/s/b:ab:b\n/s/c:abc:c\n/p/two.html:abc:c$!m, 'log - two');
like($log, qr!^/p/stub.html:e:e$!m, 'log - stub');
like($log, qr!^/p/nested.html:anci:i$!m, 'log - nested');

sub body {
	my ($name) = @_;
	return http_get("/p/$name.html") =~ /\x0d\x0a\x0d\x0a(.*)/s ? $1 : undef;
}
