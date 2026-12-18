package allowlist

import "testing"

func TestNamesEnv(t *testing.T) {
	const digest = "sha256:00000000000000000000000000000000000000000000000000000000000000a1"
	env, err := ObserveLaunchEnv([]string{"NAMED=1"})
	if err != nil {
		t.Fatal(err)
	}
	launch := RunningContainer{Digest: digest, Argv: []string{"mesh"}, Env: env}
	var present EnvMatcher
	if err := present.UnmarshalJSON([]byte(`{"present":true}`)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		env  EnvPolicy
		role string
		want bool
	}{
		{name: "any", env: EnvPolicy{Policy: PolicyAny}, role: RoleMesh},
		{name: "exact", env: EnvPolicy{Policy: PolicyExact, Values: map[string]string{"NAMED": "1"}}, role: RoleMesh, want: true},
		{name: "match", env: EnvPolicy{Policy: PolicyMatch, Variables: map[string]EnvMatcher{"NAMED": present}}, role: RoleMesh, want: true},
		{name: "no role", env: EnvPolicy{Policy: PolicyExact, Values: map[string]string{"NAMED": "1"}}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			al := &Allowlist{Workloads: map[string]Workload{"entry": {Containers: []Container{{
				Digest:  dig(t, digest),
				Role:    tc.role,
				Command: ArgvPolicy{Policy: PolicyExact, Argv: []string{"mesh"}},
				Args:    ArgvPolicy{Policy: PolicyAny},
				Mounts:  MountPolicy{Policy: PolicyAny},
				Env:     tc.env,
			}}}}}
			if got := al.BuildIndex().NamesEnv(launch, "NAMED"); got != tc.want {
				t.Errorf("NamesEnv = %v, want %v", got, tc.want)
			}
		})
	}
	if (*Index)(nil).NamesEnv(launch, "NAMED") {
		t.Error("a nil index names the variable")
	}
	if (&Allowlist{}).BuildIndex().NamesEnv(RunningContainer{Digest: "bad"}, "NAMED") {
		t.Error("an unparsable digest names the variable")
	}
}
