#!/usr/bin/env perl
# $Id$
#
# mavis_tacplus-ng-demo-mfa.pl
# (C)2001-2026 Marc Huber <Marc.Huber@web.de>
# All rights reserved.
#
# Sample MFA-only backend
# Suitable for tac_plus-ng only.
#
# Sample configuration (tac_plus-ng/sample/tac_plus-ng-demo-database.cfg):
#
# The second factor of user USER passes once the file mfa-USER-succeeded is in
# the directory MFA_DIR (default /tmp/mfa-demo). The script removes the file.
# MFA_DIR must be a directory of the user of the script, without access for
# group and others (mkdir -m 0700), so that no other user can create the file.
#

use lib '/usr/local/lib/mavis/';

use strict;
use Mavis;
use Fcntl qw(:mode);

my $mfadir = $ENV{'MFA_DIR'} // "/tmp/mfa-demo";
# without the slash at the end: "dir/" follows a symbolic link
$mfadir =~ s{(?<=.)/+\z}{};

# True if $mfadir is a directory of the script user without access for group and others
sub private_dir() {
	# lstat, not open: a directory with mode 0300 works too
	my @st = lstat($mfadir);
	return @st && S_ISDIR($st[2]) && $st[4] == $> && (S_IMODE($st[2]) & 077) == 0;
}

$| = 1;

my $in;

$/ = "\n=\n";

my @V;

while ($in = <>) {
	my ($a, $result);

	@V = ();
	$result = MAVIS_DEFERRED;

	chomp $in;

	foreach $a (split (/\n/, $in)) {
		next unless $a =~ /^(\d+) (.*)$/;
		$V[$1] = $2;
	}

	if (defined $V[AV_A_TYPE] && $V[AV_A_TYPE] ne AV_V_TYPE_TACPLUS || $V[AV_A_TACTYPE] ne AV_V_TACTYPE_MFA) {
		$result = MAVIS_DOWN;
		goto bye;
	}
	if (!defined $V[AV_A_USER]){
		$V[AV_A_USER_RESPONSE] = "User not set.";
		goto fail;
	}
	my $max = 10;

	# a "/" or NUL in the user name names a file in another directory
	if ($V[AV_A_USER] =~ /[\/\0]/) {
		$V[AV_A_USER_RESPONSE] = "MFA failed";
		goto fail;
	}
	unless (private_dir()) {
		print STDERR "mavis_tacplus-ng-demo-mfa.pl: $mfadir is not a directory of uid $> without access for group and others\n";
		goto fatal;
	}

	my $mfafile = "$mfadir/mfa-$V[AV_A_USER]-succeeded";
	for (my $i = 0; $i < $max; $i++) {
		# one use only: the file passes only if unlink removes it
		if (unlink $mfafile) {
			$V[AV_A_RESULT] = AV_V_RESULT_OK;
			last;
		}
		if ($i == $max - 1 || !$!{ENOENT}) {
			$V[AV_A_USER_RESPONSE] = "MFA failed";
			goto fail;
		}
		sleep 1;
	}

	$result = MAVIS_FINAL;
	goto bye;

fail:
	$V[AV_A_TACPROFILE] = undef;
	$V[AV_A_RESULT] = AV_V_RESULT_FAIL;
	$result = MAVIS_FINAL;
	goto bye;

fatal:
	$V[AV_A_TACPROFILE] = undef;
	$result = MAVIS_FINAL;
	$V[AV_A_RESULT] = AV_V_RESULT_ERROR;

bye:
	my ($out) = "";
	for (my $i = 0; $i <= $#V; $i++) {
		if (defined $V[$i]) {
			$V[$i] =~ tr/\n/\r/;
			$V[$i] =~ s/\0//g;
			$out .= sprintf ("%d %s\n", $i, $V[$i]);
		}
	}
	$out .= sprintf ("=%d\n", $result);
	print $out;
}
