import React, { useEffect, useRef, useState } from 'react';
import * as d3 from 'd3';
import { feature } from 'topojson-client';

export default function WorldMap({ data }: { data: any[] }) {
  const svgRef = useRef<SVGSVGElement>(null);
  const wrapperRef = useRef<HTMLDivElement>(null);
  const [topology, setTopology] = useState<any>(null);

  useEffect(() => {
    fetch('https://unpkg.com/world-atlas@2.0.2/countries-110m.json')
      .then(res => res.json())
      .then(res => setTopology(res));
  }, []);

  useEffect(() => {
    if (!topology || !svgRef.current || !wrapperRef.current) return;

    const width = wrapperRef.current.clientWidth;
    const height = 400;

    const svg = d3.select(svgRef.current);
    svg.selectAll("*").remove();

    svg.attr('width', width).attr('height', height);

    const projection = d3.geoMercator()
      .scale(width / 2 / Math.PI)
      .translate([width / 2, height / 2 + 50]);

    const path = d3.geoPath().projection(projection) as any;

    const countries = feature(topology, topology.objects.countries) as any;

    const g = svg.append('g');

    g.selectAll('path')
      .data(countries.features)
      .enter()
      .append('path')
      .attr('d', path)
      .attr('fill', '#27272a') // zinc-800
      .attr('stroke', '#3f3f46') // zinc-700
      .attr('stroke-width', 0.5);

    if (data && data.length > 0) {
      g.selectAll('circle')
        .data(data)
        .enter()
        .append('circle')
        .attr('cx', d => projection([d.lon, d.lat])?.[0] || 0)
        .attr('cy', d => projection([d.lon, d.lat])?.[1] || 0)
        .attr('r', d => Math.max(3, Math.min(10, Math.sqrt(d.count))))
        .attr('fill', d => d.type === 'source' ? '#ef4444' : '#3b82f6')
        .attr('opacity', 0.7)
        .append('title')
        .text(d => `${d.ip} (${d.country || 'Unknown'}): ${d.count} packets`);
    }

  }, [topology, data]);

  return (
    <div ref={wrapperRef} className="w-full h-[400px] overflow-hidden rounded-lg bg-zinc-950">
      <svg ref={svgRef}></svg>
      <div className="absolute top-4 right-4 flex gap-3 text-xs bg-zinc-900/80 p-2 rounded-lg border border-zinc-800">
        <div className="flex items-center gap-1.5">
          <div className="w-3 h-3 rounded-full bg-red-500 opacity-70"></div>
          <span className="text-zinc-300">Source</span>
        </div>
        <div className="flex items-center gap-1.5">
          <div className="w-3 h-3 rounded-full bg-blue-500 opacity-70"></div>
          <span className="text-zinc-300">Destination</span>
        </div>
      </div>
    </div>
  );
}
