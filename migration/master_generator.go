package migration

import (
	"crypto/rand"
	"encoding/hex"
	"os"

	"github.com/ybkuroki/go-webapp-sample/container"
	"github.com/ybkuroki/go-webapp-sample/model"
)

// seedAdminPasswordEnv is the environment variable holding the password of the seeded accounts.
const seedAdminPasswordEnv = "SEED_ADMIN_PASSWORD"

// seedAdminPassword returns the password of the seeded accounts.
// It reads SEED_ADMIN_PASSWORD; when unset, a random password is generated
// so that no predictable default credential ever exists.
func seedAdminPassword() string {
	if p := os.Getenv(seedAdminPasswordEnv); p != "" {
		return p
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// InitMasterData creates the master data used in this application.
func InitMasterData(container container.Container) {
	if container.GetConfig().Extension.MasterGenerator {
		rep := container.GetRepository()

		r := model.NewAuthority("Admin")
		_, _ = r.Create(rep)
		password := seedAdminPassword()
		a := model.NewAccountWithPlainPassword("test", password, r.ID)
		_, _ = a.Create(rep)
		a = model.NewAccountWithPlainPassword("test2", password, r.ID)
		_, _ = a.Create(rep)

		c := model.NewCategory("Technical Book")
		_, _ = c.Create(rep)
		c = model.NewCategory("Magazine")
		_, _ = c.Create(rep)
		c = model.NewCategory("Novel")
		_, _ = c.Create(rep)

		f := model.NewFormat("Paper Book")
		_, _ = f.Create(rep)
		f = model.NewFormat("e-Book")
		_, _ = f.Create(rep)
	}
}
