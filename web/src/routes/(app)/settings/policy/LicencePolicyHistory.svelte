<!-- The saved versions of the licence policy (Story 7.3): what the current one changed, then each earlier one with its changes and its whole policy, the newest first. -->
<script lang="ts">
	import { createInfiniteQuery } from '@tanstack/svelte-query';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import InlineError from '$lib/design/InlineError.svelte';
	import { errorMessage } from '$lib/envelope';
	import { ageWords } from '$lib/messages/home';
	import { licencePolicy as words, policy } from '$lib/messages/policy';
	import { changeLines, licenceVersionsKey, loadLicenceVersions } from './licence-policy';
	import LicencePolicyRules from './LicencePolicyRules.svelte';

	let { current }: { current: number } = $props();

	const versions = createInfiniteQuery(() => ({
		queryKey: licenceVersionsKey,
		queryFn: ({ pageParam }) => loadLicenceVersions(globalThis.fetch, pageParam),
		initialPageParam: undefined as string | undefined,
		getNextPageParam: (last) => last.page.next_cursor
	}));
	const all = $derived(versions.data?.pages.flatMap((page) => page.items) ?? []);
	const latest = $derived(all.find((one) => one.version === current));
	const earlier = $derived(all.filter((one) => one.version < current));
	const age = (at: string) => ageWords(Math.max(0, (Date.now() - Date.parse(at)) / 1_000));
</script>

{#if versions.isPending}
	<div aria-busy="true"><Skeleton class="h-5 w-64 max-w-full" /></div>
{/if}
{#if latest}
	<ul class="flex flex-col text-14 wrap-anywhere text-text-2" data-licence-policy-changes>
		{#each changeLines(latest) as line (line)}<li>{line}</li>{/each}
	</ul>
{/if}
{#if versions.error}
	<InlineError message={errorMessage(versions.error)} onRetry={() => versions.refetch()} />
{/if}
{#if earlier.length > 0 || versions.hasNextPage}
	<section aria-labelledby="licence-versions-title" class="flex flex-col gap-3">
		<h4 id="licence-versions-title" class="text-15 font-semibold">{words.earlier}</h4>
		<ul class="flex flex-col gap-3">
			{#each earlier as one (one.version)}
				<li class="flex flex-col gap-1 border-b border-rule pb-3" data-licence-policy-version>
					<p class="text-13 text-text-3">
						{policy.version(one.version, age(one.changed_at), one.changed_by)}
					</p>
					{#each changeLines(one) as line (line)}
						<p class="text-14 wrap-anywhere text-text-2">{line}</p>
					{/each}
					<details class="text-14">
						<summary class="w-fit cursor-pointer text-13 font-medium text-forest-ink">
							{words.whole(one.version)}
						</summary>
						<div class="pt-2"><LicencePolicyRules rules={one} /></div>
					</details>
				</li>
			{/each}
		</ul>
		{#if versions.hasNextPage}
			<button
				type="button"
				class="w-fit rounded-sm border border-input px-3 py-1.5 text-14 font-medium"
				disabled={versions.isFetchingNextPage}
				onclick={() => versions.fetchNextPage()}
			>
				{versions.isFetchingNextPage ? words.loadingOlder : words.older}
			</button>
		{/if}
	</section>
{/if}
