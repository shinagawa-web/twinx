#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http dav proxy/);

my $d = $t->testdir();
my $far = "/dev/shm/twinx_far_$$";

mkdir $far or plan(skip_all => 'no /dev/shm');
END { system('rm', '-rf', $far) if defined $far; }

plan(skip_all => 'one file system') if (stat $far)[0] == (stat $d)[0];

$t->plan(21);

$t->write_file_expand('nginx.conf', <<"EOF");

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
            root $far;
            dav_methods PUT;
            dav_access user:rw group:r all:r;
        }

        location /move/ {
            alias %%TESTDIR%%/;
            dav_methods MOVE;
        }

        location /store/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_store $far/\$arg_to;
            proxy_store_access user:rw group:r all:r;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            root %%TESTDIR%%/up;
        }
    }
}

EOF

mkdir "$d/up";
symlink $far, "$d/far";
$t->write_file('up/f', 'NEW');

$t->run();

my $date = 'Thu, 01 Jan 2015 00:00:00 GMT';
my %do = (
	PUT => sub {
		http("PUT /$_[1] HTTP/1.0\nHost: localhost\nDate: $date\n"
			. "Content-Length: 3\n\nNEW");
	},
	MOVE => sub {
		my ($t, $to) = @_;
		$t->write_file('src', 'NEW');
		chmod 0644, $t->testdir() . '/src';
		http("MOVE /move/src HTTP/1.0\nHost: localhost\n"
			. "Destination: /move/far/$to\n\n");
	},
	proxy_store => sub { http_get("/store/f?to=$_[1]"); },
);

for my $name (qw/ PUT MOVE proxy_store /) {
	old("$far/f");
	open my $held, '<', "$far/f" or die "$far/f: $!";
	$do{$name}->($t, 'f');
	settled("$far/f");

	isnt((stat "$far/f")[1], (stat $held)[1], "$name inode");
	is(mode("$far/f"), '0644', "$name mode");
	is(content("$far/f"), 'NEW', "$name content");
	is((stat "$far/f")[9], 1420070400, 'PUT time') if $name eq 'PUT';

	old("$far/behind");
	symlink "$far/behind", "$far/link";
	$do{$name}->($t, 'link');
	settled("$far/link");

	ok(!-l "$far/link", "$name replaces a symlink");
	is(content("$far/behind"), 'old', "$name leaves the file behind it");
	is(content("$far/link"), 'NEW', "$name content over a symlink");
	unlink "$far/link";
}

unlink "$far/f";
mkdir "$far/f";
$do{proxy_store}->($t, 'f');
$t->stop();

my @left = grep { /\.\d+$/ } glob "$far/*";
is("@left", '', 'nothing left beside');
like($t->read_file('error.log'),
	qr!\[crit\] .*rename\(\) "\S+/f\.\d{10}" to "\S+/f" failed \(21: !,
	'rename error');

sub old {
	my ($path) = @_;
	open my $f, '>', $path or die "$path: $!";
	print $f 'old';
	close $f;
	chmod 0600, $path;
}

sub settled {
	my ($path) = @_;
	for (1 .. 50) {
		last if content($path) eq 'NEW';
		select undef, undef, undef, 0.02;
	}
}

sub content {
	my ($path) = @_;
	open my $f, '<', $path or return '';
	local $/;
	return scalar(<$f>) // '';
}

sub mode {
	my ($path) = @_;
	return sprintf '%04o', (stat $path)[2] & 07777;
}
