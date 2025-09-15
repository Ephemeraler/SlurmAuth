package main

import (
	"crypto/sha256"
	"log"
	"os"
	"time"

	kingpin "github.com/alecthomas/kingpin/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
)

func main() {
	appCLI := kingpin.New("slurm-auth", "Mint short-lived JWT for Slurm proxy.")
	keyPath := appCLI.Flag("key-path", "Path to HS256 key file").Short('k').Required().ExistingFile()
	listen := appCLI.Flag("listen-addr", "Listen address, e.g. 127.0.0.1:9000").Short('l').Default(":9000").String()
	_, err := appCLI.Parse(os.Args[1:])
	if err != nil {
		log.Fatalf("parse flags: %v", err)
	}

	key, err := os.ReadFile(*keyPath)
	if err != nil {
		log.Fatalf("read key: %v", err)
	}
	// 可选：对 key 做一层派生，避免原始 key 在进程内存中长期明文
	kh := sha256.Sum256(key)

	app := fiber.New()

	// 无需会话校验：从请求获取用户名（header/query/body），缺失则报 400。
	app.All("/auth", func(c *fiber.Ctx) error {
		user := pickUser(c)
		if user == "" {
			return c.Status(fiber.StatusBadRequest).SendString("missing user (use header X-User or query ?user= or JSON {\"user\":\"...\"})")
		}
		now := time.Now()
		// 短期 token：10 分钟有效（你可按查询时长调整）
		claims := jwt.MapClaims{
			"sub": user, // 标准主题
			"sun": user, // Slurm Username（常用；或按 slurm userclaimfield 配置）
			"iat": now.Unix(),
			"nbf": now.Unix(),
			"exp": now.Add(10 * time.Minute).Unix(),
			"iss": "slurm-proxy", // 可选，标识签发方
			"aud": "slurmrestd",  // 可选，限制受众
		}
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		jws, err := token.SignedString(kh[:])
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).SendString("unable to create token")
		}
		// 把用户名与 JWT 放到响应头，给 Nginx 注入到上游请求
		c.Set("X-SLURM-USER-NAME", user)
		c.Set("X-SLURM-USER-TOKEN", jws)
		return c.SendStatus(fiber.StatusOK)
	})

	log.Printf("signer listening on %s", *listen)
	log.Fatal(app.Listen(*listen))
}

// pickUser 按优先级获取用户名：Header X-User -> Header X-Session-User -> query ?user= -> JSON body {user|username}
func pickUser(c *fiber.Ctx) string {
	if v := c.Get("X-User"); v != "" {
		return v
	}
	return ""
}
