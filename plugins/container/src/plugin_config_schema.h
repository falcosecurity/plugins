#pragma once

#define LONG_STRING_CONST(...) #__VA_ARGS__

const char plugin_schema_string[] = LONG_STRING_CONST(

{
  "$schema": "http://json-schema.org/draft-04/schema#",
  "required": [],
  "properties": {
    "label_max_len": {
      "type": "integer",
      "title": "Max label length",
      "description": "Labels exceeding this limit won't be reported."
    },
    "with_size": {
      "type": "boolean",
      "title": "Inspect containers with size",
      "description": "Inspect containers size where supported."
    },
    "hooks": {
      "type": "array",
      "items": {
        "enum": [
          "create",
          "start"
        ]
      },
      "title": "Hooks to be attached.",
      "description": "Hooks to be attached from the engines SDKs. Some fields are not available in 'create' hook. By default, we only attach 'create' that is guaranteed to be notified before first process starts."
    },
    "log_level": {
      "type": "string",
      "enum": [
        "trace",
        "debug",
        "info",
        "warn",
        "error"
      ],
      "title": "Log level",
      "description": "Log level for the go-worker. Valid values: trace, debug, info, warn, error. Defaults to 'warn'."
    },
    "engine_timeout": {
      "type": "integer",
      "minimum": 0,
      "title": "Container engine timeout",
      "description": "Seconds to wait for a container engine to answer while connecting to it and listing the pre-existing containers at startup, and when looking up a single container afterwards (live requests, retries and background lookups). An engine that does not answer in time is skipped, so that an unresponsive runtime socket cannot block Falco's startup nor its container enrichment. 0 disables the timeout. Defaults to 10."
    },
    "reconcile_interval": {
      "type": "integer",
      "minimum": 0,
      "title": "Cache reconciliation interval",
      "description": "Seconds between two checks of the cached containers against the container engines, to evict the exited or removed ones whose exit was not detected (eg: hostPID or shareProcessNamespace). 0 disables them. Defaults to 60."
    },
    "engines": {
      "$ref": "#/definitions/Engines",
      "title": "The plugin per-engine configuration",
      "description": "Allows to disable/enable each engine and customize sockets where available."
    }
  },
  "definitions": {
    "Engines": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "docker": {
          "$ref": "#/definitions/SocketsContainer"
        },
        "podman": {
          "$ref": "#/definitions/SocketsContainer"
        },
        "containerd": {
          "$ref": "#/definitions/SocketsContainer"
        },
        "cri": {
          "$ref": "#/definitions/SocketsContainer"
        },
        "lxc": {
          "$ref": "#/definitions/SimpleContainer"
        },
        "libvirt_lxc": {
          "$ref": "#/definitions/SimpleContainer"
        },
        "bpm": {
          "$ref": "#/definitions/SimpleContainer"
        },
        "static": {
          "$ref": "#/definitions/StaticContainer"
        }
      },
      "required": [
        "bpm",
        "containerd",
        "cri",
        "docker",
        "libvirt_lxc",
        "lxc",
        "podman"
      ],
      "title": "Engines"
    },
    "nonEmptyString": {
      "type": "string",
      "minLength": 1
    },
    "SimpleContainer": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": {
          "type": "boolean"
        }
      },
      "required": [
        "enabled"
      ],
      "title": "SimpleContainer"
    },
    "SocketsContainer": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": {
          "type": "boolean"
        },
        "sockets": {
          "type": "array",
          "items": {
            "type": "string"
          }
        }
      },
      "required": [
        "enabled"
      ],
      "oneOf": [
        {
          "properties": {
            "enabled": { "enum": [true] }
          },
          "required": ["enabled", "sockets"]
        },
        {
          "properties": {
            "enabled": { "enum": [false] }
          }
        }
      ],
      "title": "SocketsContainer"
    },
    "StaticContainer": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": {
          "type": "boolean"
        },
        "container_id": {
          "$ref": "#/definitions/nonEmptyString"
        },
        "container_name": {
          "$ref": "#/definitions/nonEmptyString"
        },
        "container_image": {
          "$ref": "#/definitions/nonEmptyString"
        }
      },
      "required": [
        "enabled"
      ],
      "oneOf": [
        {
          "properties": {
            "enabled": { "enum": [true] }
          },
          "required": ["enabled", "container_id", "container_name", "container_image"]
        },
        {
          "properties": {
            "enabled": { "enum": [false] }
          }
        }
      ],
      "title": "StaticContainer"
    }
  },
  "additionalProperties": false,
  "type": "object"
}

); // LONG_STRING_CONST macro
