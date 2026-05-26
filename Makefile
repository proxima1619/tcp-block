all:
	g++ -Wall -O2 -o tcp-block tcp-block.cpp -lpcap

clean:
	rm -f tcp-block
