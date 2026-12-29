package client_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/phantom-go/phantom/client"
)

// An HTTP client whose requests go through the server.
func Example() {
	cfg, err := client.ParseLink("phantom://password@example.com:443")
	if err != nil {
		log.Fatal(err)
	}
	c, err := client.New(*cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()

	web := http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return c.Dial(ctx, addr) },
	}}
	resp, err := web.Get("https://example.org/")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.Status)
}

// Dial succeeds before the server has reached the target. Whether it could shows
// when something is read.
func ExampleClient_Dial() {
	c, err := client.New(client.Config{Server: "example.com:443", Password: "password"})
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := c.Dial(ctx, "mail.example.org:25")
	if err != nil {
		log.Fatal("no connection to the server: ", err)
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	greeting := make([]byte, 512)
	n, err := conn.Read(greeting)
	switch {
	case err == nil:
		fmt.Printf("%s", greeting[:n])
	case errors.Is(err, io.EOF):
		fmt.Println("the server did not reach the target, or the target hung up")
	default:
		fmt.Println("the connection failed:", err)
	}
}
