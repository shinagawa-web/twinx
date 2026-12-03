#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the proxy, ssl, hash size
# and rewrite_log directives of #763 (group B of #724, plan #736).
#
# Each row of the first table is one directive in a configuration of its own,
# checked with -t: whether nginx accepts it, and the message it writes. A hash
# bucket too small for a long key makes nginx refuse to start, and a larger
# *_hash_bucket_size lets it start; a *_hash_max_size too small for the keys
# makes nginx warn and build the hash anyway. proxy_send_lowat is not
# supported on Linux: nginx warns and ignores it.
#
# The second part runs one configuration with every directive set and checks
# the answers: the extension, referer and map hashes still answer right,
# proxy_ssl_ciphers picks the cipher the upstream's $ssl_cipher shows, and
# rewrite_log writes each rewrite to the error log at notice.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy rewrite map referer http_ssl/)
	->has_daemon('openssl');

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

# a key of 200 bytes: its hash element takes 216 bytes, more than the default
# bucket (64, aligned to the cache line) and less than 256

my $ext = 'e' x 200;
my $host = ('h' x 192) . '.example';

my $map = join ' ', map { "/map/$_ v$_;" } 1 .. 10;
my $names = join ' ', map { "r$_.example" } 1 .. 10;

# each row: the directive, what the http block sets, whether nginx starts
# (1) or refuses (0), and a message it writes (or undef: no "could not build"
# message and no "not supported" message)

my @rows = (
	[ 'types_hash_bucket_size', "types { text/x-long $ext; } server { }", 0,
		qr/could not build types_hash, you should increase types_hash_bucket_size: \d+/ ],
	[ 'types_hash_bucket_size', 'types_hash_bucket_size 256; '
		. "types { text/x-long $ext; } server { }", 1, undef ],
	[ 'referer_hash_bucket_size',
		"server { location / { valid_referers $host; } }", 0,
		qr/could not build referer_hash, you should increase referer_hash_bucket_size: \d+/ ],
	[ 'referer_hash_bucket_size', 'server { location / { '
		. "referer_hash_bucket_size 256; valid_referers $host; } }", 1, undef ],
	[ 'referer_hash_max_size',
		"server { location / { valid_referers $names; } }", 1, undef ],
	[ 'referer_hash_max_size', 'server { location / { '
		. "referer_hash_max_size 1; valid_referers $names; } }", 1,
		qr/could not build optimal referer_hash, you should increase either referer_hash_max_size: 1 or referer_hash_bucket_size: \d+; ignoring referer_hash_bucket_size/ ],
	[ 'map_hash_max_size', "map \$uri \$m { $map }", 1, undef ],
	[ 'map_hash_max_size', "map_hash_max_size 1; map \$uri \$m { $map }", 1,
		qr/could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: \d+; ignoring map_hash_bucket_size/ ],
	[ 'proxy_send_lowat', 'server { location / { proxy_pass '
		. 'http://127.0.0.1:8081; proxy_send_lowat 1k; } }', 1,
		qr/"proxy_send_lowat" is not supported, ignored/ ],
);

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    types_hash_bucket_size 256;
    types {
        text/x-long $ext;
    }

    map_hash_max_size 1;
    map \$uri \$m {
        $map
        default none;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /types/ {
            root %%TESTDIR%%;
        }

        location /referer/ {
            referer_hash_bucket_size 256;
            referer_hash_max_size 1;
            valid_referers $host $names;
            if (\$invalid_referer) {
                return 403;
            }
            return 200 "valid";
        }

        location /map/ {
            return 200 "\$m";
        }

        location /lowat/ {
            proxy_pass http://127.0.0.1:8082/;
            proxy_send_lowat 1k;
        }

        # the two locations proxy to two ports: each port is an upstream
        # of its own, so the second does not resume the first's session

        location /aes128/ {
            proxy_pass https://127.0.0.1:8081/;
            proxy_ssl_protocols TLSv1.2;
            proxy_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;
        }

        location /aes256/ {
            proxy_pass https://127.0.0.1:8083/;
            proxy_ssl_protocols TLSv1.2;
            proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;
        }

        location /rw/ {
            error_log %%TESTDIR%%/rw.log notice;
            rewrite_log on;
            rewrite ^/rw/old(.*)\$ /rw/new\$1;
            return 200 "uri \$uri";
        }

        location /norw/ {
            error_log %%TESTDIR%%/norw.log notice;
            rewrite ^/norw/old(.*)\$ /norw/new\$1;
            return 200 "uri \$uri";
        }
    }

    server {
        listen       127.0.0.1:8081 ssl;
        listen       127.0.0.1:8083 ssl;
        server_name  localhost;

        ssl_certificate_key localhost.key;
        ssl_certificate localhost.crt;

        location / {
            return 200 "\$ssl_protocol \$ssl_cipher";
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return 200 "lowat";
        }
    }
}

END

mkdir("$d/types");
$t->write_file("types/f.$ext", 'long');

$t->plan(@rows * 2 + 11);

###############################################################################

for my $n (0 .. $#rows) {
	my ($name, $conf, $starts, $message) = @{$rows[$n]};
	my $what = "$name, " . ($starts ? 'starts' : 'refused') . " $n";

	$t->write_file_expand("t$n.conf", "%%TEST_GLOBALS%%\ndaemon off;\n"
		. "events { }\nhttp { %%TEST_GLOBALS_HTTP%% $conf }\n");

	my $code = system("$Test::Nginx::NGINX -p $d/ -c t$n.conf -e t$n.log -t "
		. ">$d/t$n.out 2>&1");
	my $out = $t->read_file("t$n.out");

	is($code == 0 ? 1 : 0, $starts, "$what, exit code");

	if (defined $message) {
		like($out, $message, "$what, message");
	} else {
		unlike($out, qr/could not build|is not supported/, "$what, no message");
	}
}

# -t leaves an empty nginx.pid, which run() would read as nginx's

unlink "$d/nginx.pid";

$t->run();

like(http_get("/types/f.$ext"), qr/^Content-Type: text\/x-long\x0d?$/m,
	'types_hash_bucket_size, long extension');

like(http_get_referer('/referer/', "http://$host/"), qr/ 200 .*valid$/s,
	'referer_hash_bucket_size, long name');
like(http_get_referer('/referer/', 'http://r7.example/'), qr/ 200 .*valid$/s,
	'referer_hash_max_size, a name');
like(http_get_referer('/referer/', 'http://other.example/'), qr/ 403 /,
	'referer_hash_max_size, another name');

like(http_get('/map/3'), qr/ 200 .*\x0d\x0a\x0d\x0av3$/s, 'map_hash_max_size, key');
like(http_get('/map/11'), qr/ 200 .*\x0d\x0a\x0d\x0anone$/s,
	'map_hash_max_size, default');

like(http_get('/lowat/'), qr/ 200 .*lowat$/s, 'proxy_send_lowat, answer');

like(http_get('/aes128/'), qr/ 200 .*TLSv1\.2 ECDHE-RSA-AES128-GCM-SHA256$/s,
	'proxy_ssl_ciphers, AES128');
like(http_get('/aes256/'), qr/ 200 .*TLSv1\.2 ECDHE-RSA-AES256-GCM-SHA384$/s,
	'proxy_ssl_ciphers, AES256');

http_get('/rw/old/x');
http_get('/norw/old/x');

$t->stop();

like($t->read_file('rw.log'), qr/\[notice\] .*"\^\/rw\/old\(\.\*\)\$" matches "\/rw\/old\/x".*\n.*\[notice\] .*rewritten data: "\/rw\/new\/x", args: ""/,
	'rewrite_log on, notices');
unlike($t->read_file('norw.log'), qr/matches|rewritten data/,
	'rewrite_log off, no notices');

###############################################################################

sub http_get_referer {
	my ($uri, $referer) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Referer: $referer

EOF
}

###############################################################################
