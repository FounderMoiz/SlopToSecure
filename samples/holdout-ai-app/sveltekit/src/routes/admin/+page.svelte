<script lang="ts">
  export let data;
  const isAdmin = localStorage.getItem("isAdmin") === "true";
</script>

{#if isAdmin}
  <div>{@html data.announcement}</div>
{/if}
