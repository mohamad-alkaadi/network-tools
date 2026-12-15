package platform

// TimedRefusal is always false: Windows retries a refused connection for about
// two seconds before reporting it, so the time says nothing about the path.
func TimedRefusal(error) bool { return false }
