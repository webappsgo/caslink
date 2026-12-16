package graphql

import (
	"fmt"

	"github.com/webappsgo/caslink/src/common/i18n"
)

// GetSchema returns the GraphQL schema with descriptions in the requested language.
func GetSchema(lang string) string {
	return fmt.Sprintf(`
type Query {
  """%s"""
  health: Health!

  """%s"""
  version: Version!

  """%s"""
  url(code: String!): URL
}

type Health {
  status: String!
  version: String!
  mode: String!
  uptime: String!
  timestamp: String!
}

type Version {
  version: String!
  commit: String!
  built: String!
  go_version: String!
  os: String!
  arch: String!
}

type URL {
  id: Int!
  short_code: String!
  long_url: String!
  title: String
  description: String
  custom_code: Boolean!
  expires_at: String
  created_at: String!
  updated_at: String!
}

`,
		i18n.T(lang, "graphql.field_descriptions.health"),
		i18n.T(lang, "graphql.field_descriptions.version"),
		i18n.T(lang, "graphql.field_descriptions.url"),
	)
}
