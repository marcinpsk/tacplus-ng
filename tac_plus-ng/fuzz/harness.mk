# Links the fuzz harnesses with the objects and libraries of tac_plus-ng.
# build.sh runs it in the tac_plus-ng build directory, after the normal "make".

include $(BASE)/tac_plus-ng/Makefile.obj

VPATH := $(BASE)/tac_plus-ng/fuzz:$(VPATH)

# main.c without its main(): the harness gets main() from the fuzzer driver
HARNESS_OBJ = fuzz_common.o $(filter-out main.o,$(OBJ)) main-nomain.o

main-nomain.o: main.c headers.h $(BASE)/misc/version.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -Dmain=tac_plus_ng_main -c -o $@ $<

fuzz_%.o: fuzz_%.c fuzz_common.h headers.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -I$(BASE)/tac_plus-ng -c -o $@ $<

fuzz_%: fuzz_%.o $(HARNESS_OBJ)
	$(CC) $(LDFLAGS) $(FUZZ_LDFLAGS) -o $@ $^ $(LIB)
