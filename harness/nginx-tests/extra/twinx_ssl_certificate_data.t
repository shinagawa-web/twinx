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
	->has(qw/http http_ssl map proxy stream stream_ssl stream_return socket_ssl/)
	->has_daemon('openssl');

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my %pem;

foreach my $name ('fixed', 'variable', 'client') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";

	foreach my $type ('crt', 'key') {
		$pem{"$name.$type"} = $t->read_file("$name.$type");
		unlink "$d/$name.$type";
	}
}

$t->write_file_expand('nginx.conf', <<"END")->plan(8);

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map \$server_port \$crt {
        default "$pem{'variable.crt'}";
    }

    map \$server_port \$key {
        default "$pem{'variable.key'}";
    }

    map \$server_port \$whole_crt {
        default "data:$pem{'client.crt'}";
    }

    map \$server_port \$whole_key {
        default "data:$pem{'client.key'}";
    }

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate "data:$pem{'fixed.crt'}";
        ssl_certificate_key "data:$pem{'fixed.key'}";

        ssl_verify_client optional_no_ca;

        location / {
            return 200 "\$ssl_client_s_dn";
        }
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_certificate data:\$crt;
        ssl_certificate_key data:\$key;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_certificate \$whole_crt;
        ssl_certificate_key \$whole_key;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /fixed {
            proxy_pass https://127.0.0.1:8443;
            proxy_ssl_session_reuse off;
            proxy_ssl_certificate "data:$pem{'client.crt'}";
            proxy_ssl_certificate_key "data:$pem{'client.key'}";
        }

        location /variable {
            proxy_pass https://127.0.0.1:8443;
            proxy_ssl_session_reuse off;
            proxy_ssl_certificate data:\$crt;
            proxy_ssl_certificate_key data:\$key;
        }

        location /whole {
            proxy_pass https://127.0.0.1:8443;
            proxy_ssl_session_reuse off;
            proxy_ssl_certificate \$whole_crt;
            proxy_ssl_certificate_key \$whole_key;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map \$server_port \$crt {
        default "$pem{'variable.crt'}";
    }

    map \$server_port \$key {
        default "$pem{'variable.key'}";
    }

    server {
        listen       127.0.0.1:8446 ssl;
        return       ok;

        ssl_certificate "data:$pem{'fixed.crt'}";
        ssl_certificate_key "data:$pem{'fixed.key'}";
    }

    server {
        listen       127.0.0.1:8447 ssl;
        return       ok;

        ssl_certificate data:\$crt;
        ssl_certificate_key data:\$key;
    }
}

END

$t->run();

like(cn(8443), qr/CN=fixed/, 'http, fixed');
like(cn(8444), qr/CN=variable/, 'http, data with a variable');
like(cn(8445), qr/CN=client/, 'http, data from a variable');

like(http_get('/fixed'), qr/CN=client$/, 'proxy, fixed');
like(http_get('/variable'), qr/CN=variable$/, 'proxy, data with a variable');
like(http_get('/whole'), qr/CN=client$/, 'proxy, data from a variable');

like(cn(8446), qr/CN=fixed/, 'stream, fixed');
like(cn(8447), qr/CN=variable/, 'stream, data with a variable');

sub cn {
	my ($port) = @_;
	my $s = http('', start => 1, PeerAddr => '127.0.0.1:' . port($port), SSL => 1)
		or return '';
	return $s->dump_peer_certificate();
}
