TARGETNAME	:= proto_radius_quic

#
#  RADIUS over QUIC needs OpenSSL.  The module itself checks for QUIC support in OpenSSL.
#
ifneq ($(OPENSSL_LIBS),)
TARGET		:= $(TARGETNAME)$(L)
endif

SOURCES		:= proto_radius_quic.c

TGT_PREREQS	:= libfreeradius-radius$(L) proto_radius$(L) libfreeradius-tls$(L)
TGT_LDLIBS	:= $(LIBS) $(OPENSSL_LIBS)
TGT_LDFLAGS	:= $(OPENSSL_FLAGS)
