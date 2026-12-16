TARGET		:= radclient$(E)
SOURCES		:= radclient.c radclient_quic.c ${top_srcdir}/src/modules/rlm_mschap/smbdes.c \
		   ${top_srcdir}/src/modules/rlm_mschap/mschap.c

TGT_PREREQS	:= libfreeradius-radius$(L)

SRC_CFLAGS	:= -I${top_srcdir}/src/modules/rlm_mschap
TGT_LDLIBS	:= $(LIBS)

#
#  RADIUS/QUIC (-P quic) uses the QUIC client bio, which needs the TLS library, which in turn needs the
#  server library.  The server library also has packet.c.
#
ifneq ($(OPENSSL_LIBS),)
TGT_PREREQS	+= $(LIBFREERADIUS_SERVER) libfreeradius-bio$(L) libfreeradius-bio-tls$(L)
TGT_LDLIBS	+= $(OPENSSL_LIBS)
TGT_LDFLAGS	:= $(OPENSSL_FLAGS)
else
SOURCES		+= ${top_srcdir}/src/lib/server/packet.c
endif
