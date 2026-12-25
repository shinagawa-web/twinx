#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http addition auth_request mirror proxy rewrite ssi/)->plan(28);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone $server_name zone=slow:1m rate=5r/s;

    log_format f '$request_uri $uri $bytes_sent $body_bytes_sent';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;
        access_log %%TESTDIR%%/a.log f;
        log_subrequest on;

        location /auth/ {
            auth_request /yes;
        }
        location /denied/ {
            auth_request /no;
        }
        location = /yes {
            return 204;
        }
        location = /no {
            return 403;
        }
        location /mirror/ {
            mirror /empty;
        }
        location /mirror_up/ {
            mirror /up/sub.html;
        }
        location /mirror_proxied/ {
            mirror /empty;
            proxy_pass http://127.0.0.1:8081/slow/;
        }
        location /at_once/ {
            postpone_output 0;
            ssi on;
        }
        location = /empty {
            return 204;
        }
        location /nested.html {
            ssi on;
        }
        location /failed {
            return 404;
        }
        location /ssi/ {
            ssi on;
        }
        location /added/ {
            add_after_body /sub.html;
        }
        location /before/ {
            add_before_body /big.html;
            add_after_body /sub.html;
        }
        location /added_big/ {
            add_after_body /big.html;
        }
        location /up/ {
            proxy_pass http://127.0.0.1:8081/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;
        root %%TESTDIR%%;
        access_log off;

        location /slow/ {
            limit_req zone=slow burst=5;
        }
    }
}

END

my $d = $t->testdir();
mkdir "$d/$_"
	for qw/ auth denied mirror mirror_up ssi at_once added added_big before slow /;

$t->write_file('sub.html', 'sub');
$t->write_file('big.html', 'b' x 5000);

for my $n (qw/ auth denied mirror mirror_up added added_big before slow /) {
	$t->write_file("$n/x.html", $n);
	$t->write_file("$n/l.html", 'l' x 3000);
}

my $sub = '<!--#include virtual="/sub.html" -->';
my $big = '<!--#include virtual="/big.html" -->';

$t->write_file('nested.html', "n${big}m${sub}");
$t->write_file('at_once/x.html', "x${sub}y${sub}z");
$t->write_file('ssi/x.html', "x${sub}y");
$t->write_file('ssi/l.html', 'l' x 3000 . "${sub}y");
$t->write_file('ssi/b.html', "x${big}y${sub}z");
$t->write_file('ssi/u.html', 'x<!--#include virtual="/up/big.html" -->y');
$t->write_file('ssi/n.html', 'x<!--#include virtual="/nested.html" -->y');
$t->write_file('ssi/s.html', "x${big}"
	. '<!--#include virtual="/sub.html" set="v" -->y');
$t->write_file('ssi/t.html', "x${big}" . '<!--#block name="b" -->'
	. 's' x 2000 . '<!--#endblock -->'
	. '<!--#include virtual="/failed" stub="b" -->y');

$t->run();

###############################################################################

my %sent;

for my $uri (qw# /auth/x /auth/l /denied/x /mirror/x /mirror/l /mirror_up/x
	/mirror_up/l /ssi/x /ssi/l /ssi/b /ssi/u /ssi/n /ssi/s /ssi/t /at_once/x
	/added/x /added/l /added_big/x /added_big/l /before/x #)
{
	$sent{$uri} = sizes(http_get("$uri.html"));
}

http_get('/mirror_proxied/x.html');
$sent{'/mirror_proxied/x'} = sizes(http_get('/mirror_proxied/x.html'));
$sent{head} = sizes(http_head('/mirror/l.html?head'));
$sent{chunked} = sizes(http(<<EOF));
GET /ssi/l.html?chunked HTTP/1.1
Host: localhost
Connection: close

EOF

$t->stop();

my $log = $t->read_file('a.log');

logged($log, '/auth/x.html', '/yes', 0, 'auth_request');
logged($log, '/auth/l.html', '/yes', 0, 'auth_request, large response');
logged($log, '/denied/x.html', '/no', 0, 'auth_request, denied');

logged($log, '/mirror/x.html', '/empty', $sent{'/mirror/x'}[1], 'mirror');
logged($log, '/mirror/l.html', '/empty', $sent{'/mirror/l'}[1],
	'mirror, large response');
logged($log, '/mirror_up/x.html', '/up/sub.html', $sent{'/mirror_up/x'}[1],
	'mirror passed to an upstream');
logged($log, '/mirror_up/l.html', '/up/sub.html', $sent{'/mirror_up/l'}[1],
	'mirror passed to an upstream, large response');
logged($log, '/mirror/l.html?head', '/empty', $sent{head}[1], 'mirror of HEAD');
logged($log, '/mirror_proxied/x.html', '/empty', 0,
	'mirror done before the response');

logged($log, '/ssi/x.html', '/sub.html', 0, 'ssi, postponed');
logged($log, '/ssi/l.html', '/sub.html', $sent{'/ssi/l'}[0] + 3000,
	'ssi, sent before the include');
logged($log, '/ssi/b.html', '/big.html', $sent{'/ssi/b'}[0] + 5001,
	'ssi, large include');
logged($log, '/ssi/b.html', '/sub.html', $sent{'/ssi/b'}[0] + 5001,
	'ssi, include postponed after a large one');
logged($log, '/ssi/u.html', '/up/big.html', $sent{'/ssi/u'}[0] + 5001,
	'ssi, include passed to an upstream');
logged($log, '/ssi/n.html', '/big.html', $sent{'/ssi/n'}[0] + 5002,
	'ssi, nested large include');
logged($log, '/ssi/n.html', '/sub.html', $sent{'/ssi/n'}[0] + 5002,
	'ssi, nested include');
logged($log, '/ssi/n.html', '/nested.html', $sent{'/ssi/n'}[0] + 5002,
	'ssi, include with includes');
logged($log, '/ssi/s.html', '/sub.html', $sent{'/ssi/s'}[0] + 5001,
	'ssi, include into a variable');
logged($log, '/ssi/t.html', '/failed', $sent{'/ssi/t'}[0] + 7001, 'ssi, stub');
logged($log, '/at_once/x.html', '/sub.html', $sent{'/at_once/x'}[0] + 4,
	'ssi, postpone_output 0');
like($log, qr!^/ssi/l.html\?chunked /sub.html (\d+) \1$!m, 'ssi, chunked');
is(($log =~ m!^/ssi/l.html\?chunked /sub.html (\d+)!m)[0],
	$sent{chunked}[0] + 3007, 'ssi, size of a chunk');

logged($log, '/added/x.html', '/sub.html', 0, 'addition, postponed');
logged($log, '/added/l.html', '/sub.html', $sent{'/added/l'}[0] + 3000,
	'addition, sent before');
logged($log, '/added_big/x.html', '/big.html', $sent{'/added_big/x'}[1],
	'addition, large');
logged($log, '/added_big/l.html', '/big.html', $sent{'/added_big/l'}[1],
	'addition, both large');
logged($log, '/before/x.html', '/big.html', $sent{'/before/x'}[0] + 5000,
	'addition before');
logged($log, '/before/x.html', '/sub.html', $sent{'/before/x'}[0] + 5000,
	'addition before and after');

###############################################################################

sub sizes {
	my ($r) = @_;
	return [index($r, "\x0d\x0a\x0d\x0a") + 4, length($r)];
}

sub logged {
	my ($log, $request, $uri, $n, $name) = @_;
	my ($got) = $log =~ m!^\Q$request $uri\E (\d+ \d+)$!m;
	is($got, "$n $n", $name);
}

###############################################################################
