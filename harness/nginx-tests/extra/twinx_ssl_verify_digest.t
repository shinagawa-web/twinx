#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy socket_ssl/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_client_certificate root.crt;
    ssl_verify_depth 2;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_verify_client on;
        error_page 495 =200 /;

        return 200 "verify:$ssl_client_verify:";
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_ssl_verify on;
        proxy_ssl_verify_depth 2;
        proxy_ssl_trusted_certificate root.crt;

        location /sha1 {
            proxy_ssl_name end_sha1;
            proxy_pass https://127.0.0.1:8081;
        }

        location /sha256 {
            proxy_ssl_name end;
            proxy_pass https://127.0.0.1:8082;
        }
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

foreach my $cert (['localhost', 'sha256', 'FALSE'], ['root', 'sha1', 'TRUE'],
	['int_sha1', 'sha1', 'TRUE', 'root'], ['int', 'sha256', 'TRUE', 'root'],
	['end', 'sha256', 'FALSE', 'root'], ['end_sha1', 'sha1', 'FALSE', 'root'],
	['end_md5', 'md5', 'FALSE', 'root'],
	['below_sha1', 'sha256', 'FALSE', 'int_sha1'],
	['below', 'sha256', 'FALSE', 'int'])
{
	my ($name, $digest, $is_ca, $ca) = @$cert;
	my $signer = $ca ? "-CA $d/$ca.crt -CAkey $d/$ca.key" : '';

	system("openssl req -x509 -new -days 1 -$digest "
		. "-addext basicConstraints=critical,CA:$is_ca "
		. "-config $d/openssl.conf -subj /CN=$name/ $signer "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

foreach my $s (['end_sha1', 8081], ['end', 8082]) {
	my ($name, $port) = @$s;
	$t->run_daemon('openssl', 's_server', '-quiet', '-www',
		'-accept', '127.0.0.1:' . port($port),
		'-cipher', 'DEFAULT:@SECLEVEL=0',
		'-cert', "$d/$name.crt", '-key', "$d/$name.key");
}

$t->run()->plan(8);

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

my $weak = 'FAILED:CA signature digest algorithm too weak';

is(verify($d, 'end'), 'SUCCESS', 'root signed with SHA-1');
is(verify($d, 'below', 'int'), 'SUCCESS', 'intermediate signed with SHA-256');
is(verify($d, 'end_sha1'), $weak, 'end signed with SHA-1');
is(verify($d, 'end_md5'), $weak, 'end signed with MD5');
is(verify($d, 'below_sha1', 'int_sha1'), $weak,
	'intermediate signed with SHA-1');

like(http_get('/sha1'), qr/502 Bad/, 'upstream signed with SHA-1');
like(http_get('/sha256'), qr/200 OK/i, 'upstream signed with SHA-256');


$t->stop();

like($t->read_file('error.log'),
	qr/upstream SSL certificate verify error: \(68:CA signature digest algorithm too weak\)/,
	'upstream error');

sub verify {
	my ($dir, $name, $int) = @_;
	my $chain = $int ? "-cert_chain $dir/$int.crt" : '';
	my $port = port(8443);

	my $r = `printf 'GET / HTTP/1.0\\r\\n\\r\\n' | openssl s_client -quiet -connect 127.0.0.1:$port -cipher DEFAULT:\@SECLEVEL=0 -cert $dir/$name.crt -key $dir/$name.key $chain 2>>$dir/openssl.out`;
	return $r =~ /verify:(.*):$/s ? $1 : $r;
}

###############################################################################
