#!/usr/bin/perl

use warnings;
use strict;

use POSIX ();
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite map geo split_clients proxy/)
	->has(qw/auth_request ssi stream stream_return stream_map stream_set/)
	->plan(27);

$t->write_file_expand('nginx.conf', <<'EOF2');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $ARG_a $MyMap {
        default            none;
        ~^x(?<InMap>.+)$   in:$inmap;
    }

    geo $Arg_Ip $MyGeo {
        default      far;
        192.0.2.0/24 near;
    }

    split_clients $URI $MySplit {
        * all;
    }

    log_format Case "$URI $STATUS $Pipe $Body_Bytes_Sent";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /map { return 200 "$mymap|$MYMAP|"; }
        location /geo { return 200 "$mygeo|$MYGEO|"; }
        location /split { return 200 "$mysplit|$MYSPLIT|"; }

        location /set {
            set $Aa one;
            set $aA "$AA-two";
            return 200 "$aa|$Aa|${AA}|";
        }

        location /if {
            set $Cond b;
            if ($COND = b) { return 200 "equal|"; }
            return 200 "different|";
        }

        location /ifre {
            if ($Uri ~ ^/ifre/(?<Tail>.+)$) { return 200 "$tail|$TAIL|"; }
            return 200 "none|";
        }

        location ~ ^/loc/(?<Name>.+)$ { return 200 "$name|$Name|"; }
        location ~ ^/two/(?<n>.)(?<N>.)$ { return 200 "$n|$N|"; }

        location /rw/ { rewrite ^/rw/(?<Part>.+)$ /to/$part last; }
        location /to/ { return 200 "$uri $PART|"; }

        location /core { return 200 "$HOST|$Uri|$Request_Method|${SCHEME}|"; }

        location /prefix {
            return 200 "$HTTP_X_Foo|$ARG_Foo|$Cookie_Foo|";
        }

        location /args {
            set $ARGS z=1;
            return 200 "$args|$Arg_Z|";
        }

        location /auth {
            auth_request /authorize;
            auth_request_set $AuthUser $Upstream_Http_X_User;
            add_header X-Auth "$authuser|$AUTHUSER|";
            add_header X-Up "$UPSTREAM_HTTP_X_User|";
            proxy_pass http://127.0.0.1:8081;
        }

        location = /authorize {
            internal;
            proxy_pass http://127.0.0.1:8081/check;
        }

        location /ssi { ssi on; }

        location /unset {
            if ($arg_q) { set $UnSet 1; }
            return 200 "[$UNSET]";
        }

        location /log {
            access_log %%TESTDIR%%/case.log Case;
            return 200 "body";
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  ~^(?<Sub>.+)\.example$;

        location / { return 200 "$sub|$SUB|"; }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / { add_header X-User proxied; return 200 "ok"; }
        location /check { add_header X-User checked; return 204; }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map $REMOTE_addr $MyStream {
        ~^(?<Net>\d+)\.   net:$net;
    }

    server {
        listen  127.0.0.1:8082;
        set     $MySet $mystream;
        return  "$MYSTREAM|$myset|$NET|$Protocol|";
    }
}

EOF2

$t->write_file('ssi.html',
	'<!--#set var="VaR" value="v" --><!--#echo var="vAr" -->|'
	. '<!--#set var="two" value="$VAR$Arg_A" --><!--#echo var="TWO" -->|'
	. '<!--#echo var="ARG_A" -->|'
	. '<!--#if expr="$Arg_A = /^(?P<Cap>.)/" --><!--#echo var="cAP" -->'
	. '<!--#endif -->|');

$t->run();

like(http_get('/map?a=1'), qr/\r\n\r\nnone\|none\|$/, 'map');
like(http_get('/map?a=xyz'), qr/\r\n\r\nin:yz\|in:yz\|$/, 'capture in map');
like(http_get('/geo?ip=192.0.2.1'), qr/\r\n\r\nnear\|near\|$/, 'geo');
like(http_get('/split'), qr/\r\n\r\nall\|all\|$/, 'split_clients');
like(http_get('/set'), qr/\r\n\r\none-two\|one-two\|one-two\|$/, 'set');
like(http_get('/if'), qr/\r\n\r\nequal\|$/, 'if');
like(http_get('/ifre/end'), qr/\r\n\r\nend\|end\|$/, 'capture in if');
like(http_get('/loc/abc'), qr/\r\n\r\nabc\|abc\|$/, 'capture in location');
like(http_get('/two/xy'), qr/\r\n\r\nx\|x\|$/, 'captures that differ in case');
like(http_get('/rw/abc'), qr/\r\n\r\n\/to\/abc abc\|$/, 'capture in rewrite');
like(http_get('/core'), qr/\r\n\r\nlocalhost\|\/core\|GET\|http\|$/, 'core');
like(http(<<EOF3), qr/\r\n\r\nhead\|arg\|cookie\|$/, 'prefixes');
GET /prefix?foo=arg HTTP/1.0
Host: localhost
X-Foo: head
Cookie: foo=cookie

EOF3
like(http_get('/args?a=b'), qr/\r\n\r\nz=1\|1\|$/, 'set args');

like(http("GET / HTTP/1.0\nHost: abc.example\n\n"), qr/\r\n\r\nabc\|abc\|$/,
	'capture in server_name');

my $r = http_get('/auth');
like($r, qr/X-Auth: checked\|checked\|\r/, 'auth_request_set');
like($r, qr/X-Up: proxied\|\r/, 'upstream_http');

like(http_get('/ssi.html?a=qr'), qr/\r\n\r\nv\|vqr\|qr\|q\|$/, 'ssi');

like(http_get('/unset'), qr/\r\n\r\n\[\]$/, 'uninitialized');
http_get('/log');

is(stream('127.0.0.1:' . port(8082))->read(), 'net:127|net:127|127|TCP|',
	'stream');

$t->stop();

is($t->read_file('case.log'), "/log 200 . 4\n", 'log_format');
like($t->read_file('error.log'), qr/using uninitialized "unset" variable/,
	'uninitialized in lower case');

like(refused($t, 'http { server { return 200 $NoSuch; } }'),
	qr/unknown "nosuch" variable/, 'unknown in http');
like(refused($t, 'http { map $NoSuch $a { default 1; } }'),
	qr/unknown "nosuch" variable/, 'unknown in map');
like(refused($t, 'stream { server { listen 127.0.0.1:8083; return $NoSuch; } }'),
	qr/unknown "nosuch" variable/, 'unknown in stream');
like(refused($t, 'http { server { set $Uri 1; } }'),
	qr/the duplicate "Uri" variable/, 'duplicate in http');
like(refused($t, 'stream { server { listen 127.0.0.1:8083; '
	. 'set $Remote_Addr 1; return 1; } }'),
	qr/the duplicate "Remote_Addr" variable/, 'duplicate in stream');
like(refused($t, 'http { server { return $Scheme://example.com/; } }'),
	qr/invalid return code "\$Scheme:\/\/example\.com\/"/, 'return $Scheme');

sub refused {
	my ($t, $block) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf',
		"%%TEST_GLOBALS%%\nevents { }\n$block\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	waitpid($pid, 0);
	return $t->read_file('test.err');
}
