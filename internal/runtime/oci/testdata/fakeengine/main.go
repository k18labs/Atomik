package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type record struct {
	Calls      [][]string           `json:"calls"`
	Containers map[string]container `json:"containers"`
}

type container struct {
	State  string            `json:"state"`
	Labels map[string]string `json:"labels"`
}

func main() {
	path := os.Getenv("ATOMIK_OCI_FAKE_STATE")
	if path == "" {
		fmt.Fprintln(os.Stderr, "missing fake state path")
		os.Exit(2)
	}
	r := record{Containers: map[string]container{}}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &r)
	}
	if r.Containers == nil {
		r.Containers = map[string]container{}
	}
	args := os.Args[1:]
	r.Calls = append(r.Calls, append([]string(nil), args...))
	write := func() { b, _ := json.Marshal(r); _ = os.WriteFile(path, b, 0600) }
	if os.Getenv("ATOMIK_OCI_FAKE_MODE") == "overflow" {
		fmt.Print(string(make([]byte, 65<<10)))
		write()
		return
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "missing command")
		os.Exit(2)
	}
	switch args[0] {
	case "info":
		if os.Getenv("ATOMIK_OCI_FAKE_MODE") == "unavailable" {
			fmt.Fprintln(os.Stderr, "fake engine is unavailable")
			os.Exit(3)
		}
		fmt.Println("fake OCI engine")
	case "create":
		if os.Getenv("ATOMIK_OCI_FAKE_MODE") == "malformed" {
			fmt.Print("container id with spaces\n")
			write()
			return
		}
		name := ""
		labels := map[string]string{}
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "--name" {
				name = args[i+1]
			}
			if args[i] == "--label" {
				parts := strings.SplitN(args[i+1], "=", 2)
				if len(parts) == 2 {
					labels[parts[0]] = parts[1]
				}
			}
		}
		if name == "" {
			fmt.Fprintln(os.Stderr, "missing name")
			os.Exit(2)
		}
		r.Containers[name] = container{State: "created", Labels: labels}
		fmt.Println("abcdef123456")
		write()
	case "start":
		if len(args) < 2 {
			os.Exit(2)
		}
		c := r.Containers[args[1]]
		c.State = "running"
		r.Containers[args[1]] = c
		fmt.Println(args[1])
		write()
	case "inspect":
		if os.Getenv("ATOMIK_OCI_FAKE_MODE") == "malformed-inspect" {
			fmt.Print("running not-a-number extra-fields\n")
			return
		}
		if len(args) < 4 {
			os.Exit(2)
		}
		name := args[len(args)-1]
		c := r.Containers[name]
		if strings.Contains(args[2], "Config.Labels") {
			b, _ := json.Marshal(c.Labels)
			fmt.Printf("%s\n%s\n0\n", b, c.State)
		} else {
			fmt.Printf("%s 0\n", c.State)
		}
	case "logs":
		if len(args) < 4 || args[1] != "--tail" || args[2] != "1000" {
			fmt.Fprintln(os.Stderr, "missing bounded log request")
			os.Exit(2)
		}
		fmt.Println("fake workload output")
		fmt.Fprintln(os.Stderr, "fake workload error")
	case "ps":
		filter := ""
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "--filter" {
				filter = args[i+1]
			}
		}
		if filter != "" && os.Getenv("ATOMIK_OCI_FAKE_MODE") == "malformed-list" {
			fmt.Println("not-an-atomik-container-name")
			return
		}
		key, value, _ := strings.Cut(strings.TrimPrefix(filter, "label="), "=")
		for name, c := range r.Containers {
			if filter == "" || c.Labels[key] == value {
				fmt.Println(name)
			}
		}
	case "stop":
		if len(args) < 2 {
			os.Exit(2)
		}
		name := args[len(args)-1]
		c := r.Containers[name]
		c.State = "exited"
		r.Containers[name] = c
		fmt.Println(args[len(args)-1])
		write()
	case "rm":
		if len(args) < 2 {
			os.Exit(2)
		}
		name := args[len(args)-1]
		delete(r.Containers, name)
		fmt.Println(name)
		write()
	default:
		fmt.Fprintln(os.Stderr, "unsupported fake command", filepath.Base(args[0]))
		os.Exit(2)
	}
}
