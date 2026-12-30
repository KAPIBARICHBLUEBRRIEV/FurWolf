package main

import (
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
	"net/http"
)

const demoURL = feeds.DemoURL

// RU: Портал использует тот же временный узел, что и дополнение Firefox.
// EN: Use the same temporary peer as the Firefox add-on.
func demoFeed(dir, root string) (federation.Subscription, *http.Server, error) {
	return feeds.Demo(dir, root)
}
