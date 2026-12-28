#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use MIME::Base64;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy access auth_basic limit_req rewrite/)->plan(17);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $uri  zone=req:1m  rate=1r/m;

    log_format  vars  '$uri $status a:$a b:$b c:$c';
    log_format  body  '$uri $http_x_a $request_body';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log   %%TESTDIR%%/vars.log  vars;
        rewrite_log  on;

        proxy_set_header  X-A  "a:$a b:$b c:$c";

        set  $a  "${a}x";

        if ($arg_b ~ "^(\d)") {
            set  $b  "${b}$1";
        }

        rewrite  ^/other  /never;
        rewrite  ^/rewrite(.*)  /moved$1;

        if ($arg_r) {
            return  200  "uri:$uri:$a:";
        }

        if ($arg_k) {
            break;
        }

        set  $a  "${a}y";

        location / {
            deny        all;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /basic {
            auth_basic            $a;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /req {
            limit_req   zone=req;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /script/deny {
            set         $c  "${c}$a";
            deny        all;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /script/basic {
            set                   $c  "${c}$a";
            rewrite               ^/location  /never;
            auth_basic            $c;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /script/req {
            if ($b) {
                set  $c  "${c}$b";
            }
            limit_req   zone=req;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /script/return {
            set     $c  "${c}$a";
            deny    all;
            return  200  "uri:$uri:$a:$c:";
        }

        location /moved {
            proxy_pass  http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log  %%TESTDIR%%/body.log  body;

        location / {
            proxy_pass  http://127.0.0.1:8082;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        access_log  off;

        location / {
            return  200  "uri:$uri:";
        }
    }
}

EOC

$t->write_file('htpasswd', 'user:{PLAIN}right' . "\n");

$t->run();

my $right = 'Authorization: Basic ' . encode_base64('user:right', '') . CRLF;

like(answer(post('/deny')), qr/ 403 /, 'deny');
like(answer(post('/deny?b=1&k=1')), qr/ 403 /, 'if and break - deny');
like(answer(post('/basic')), qr/ 401 .*realm="xy"/s, 'auth_basic');
like(rest('/req'), qr!uri:/req:!, 'limit_req passed');
like(answer(post('/req')), qr/ 503 /, 'limit_req refused');

like(answer(post('/script/deny')), qr/ 403 /, 'location script - deny');
like(answer(post('/script/basic?b=1')), qr/ 401 .*realm="xy"/s,
	'location script - auth_basic');
like(rest('/script/req?b=1'), qr!uri:/script/req:!,
	'location script - limit_req passed');
like(answer(post('/script/req?b=1')), qr/ 503 /,
	'location script - limit_req refused');

like(rest('/script/basic/right?b=1', $right), qr!uri:/script/basic/right:!,
	'right password');
like(rest('/script/return'), qr!uri:/script/return:xy:xy:!,
	'location return');
like(rest('/deny?r=1'), qr!uri:/deny:x:!, 'server return');
like(rest('/rewrite/a'), qr!uri:/moved/a:!, 'server rewrite');

$t->stop();

is($t->read_file('vars.log') =~ s/:-/:/gr, <<'EOF', 'log');
/deny 403 a:xy b: c:
/deny 403 a:x b:1 c:
/basic 401 a:xy b: c:
/req 200 a:xy b: c:
/req 503 a:xy b: c:
/script/deny 403 a:xy b: c:xy
/script/basic 401 a:xy b:1 c:xy
/script/req 200 a:xy b:1 c:1
/script/req 503 a:xy b:1 c:1
/script/basic/right 200 a:xy b:1 c:xy
/script/return 200 a:xy b: c:xy
/deny 200 a:x b: c:
/moved/a 200 a:xy b: c:
EOF

is($t->read_file('body.log'), <<'EOF', 'variables and body at the upstream');
/req a:xy b: c: 0123456789
/script/req a:xy b:1 c:1 0123456789
/script/basic/right a:xy b:1 c:xy 0123456789
/moved/a a:xy b: c: 0123456789
EOF

my @lines = $t->read_file('error.log')
	=~ /"\^(\S+)" (matches|does not match) "(\S+)"/g;
my %lines;
while (my ($re, $what, $uri) = splice @lines, 0, 3) {
	push @{$lines{$uri}}, "$re $what";
}

is_deeply($lines{'/script/basic/right'}, [
	'/other does not match', '/rewrite(.*) does not match',
	'/location does not match'
], 'rewrite_log - once and in order');
is_deeply($lines{'/rewrite/a'}, [
	'/other does not match', '/rewrite(.*) matches'
], 'rewrite_log - match');

sub post {
	my ($uri, $fields) = @_;
	return http("POST $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Content-Length: 10' . CRLF . ($fields || '') . CRLF, start => 1);
}

sub rest {
	my ($uri, $fields) = @_;
	my $s = post($uri, $fields);
	select undef, undef, undef, 0.3;
	print $s '0123456789';
	return answer($s);
}

sub answer {
	my ($s) = @_;
	my $got = '';

	while ($got !~ /\x0d\x0a\x0d\x0a.*(?:<\/html>\x0d\x0a|uri:\S+:)/s
		&& IO::Select->new($s)->can_read(3))
	{
		$s->sysread($got, 4096, length $got) or last;
	}

	log_in($got);
	return $got;
}
