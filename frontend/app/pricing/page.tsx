import PricingTable from "@/components/PricingTable";

export const metadata = { title: "Pricing" };

export default function PricingPage() {
  return (
    <main className="relative">
      <div className="glow pointer-events-none absolute inset-0" />
      <div className="relative mx-auto max-w-6xl px-5 py-20">
        <div className="text-center">
          <div className="eyebrow">Pricing</div>
          <h1 className="mt-3 text-4xl font-bold tracking-tight text-white sm:text-5xl">Security that fits a startup budget</h1>
          <p className="mx-auto mt-4 max-w-xl text-slate-400">
            Free finds and explains the bugs. Pro fixes them and proves each fix. Team adds private repos and regression tracking. Pay weekly or monthly.
          </p>
        </div>
        <div className="mt-12">
          <PricingTable />
        </div>
      </div>
    </main>
  );
}
