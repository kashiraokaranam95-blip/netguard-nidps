#!/bin/sh
/usr/sbin/sshd
exec apache2ctl -D FOREGROUND
