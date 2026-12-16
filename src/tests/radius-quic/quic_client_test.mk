#
#  A RADIUS/QUIC client which sends malformed input on purpose, for the tests
#  in this directory.  It needs OpenSSL, and checks for QUIC support itself.
#
ifneq ($(OPENSSL_LIBS),)
TARGET		:= quic_client_test$(E)
endif

SOURCES		:= quic_client_test.c

TGT_LDLIBS	:= $(LIBS) $(OPENSSL_LIBS)
TGT_LDFLAGS	:= $(LDFLAGS) $(OPENSSL_FLAGS)
TGT_PREREQS	:= $(LIBFREERADIUS_UTIL)

TGT_INSTALLDIR	:=
